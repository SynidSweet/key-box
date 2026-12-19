// KBOX-6: core downloads a new pinned binary. The archive a runtime.lock pin names is fetched through the egress gate as
// caller `update` (so only hosts deploy/egress-hosts.json lists for `update` are reached, redirects included), gunzipped and
// scanned for the one member the bootstrap extracts. The member's bytes are hashed as they are written to
// `<dir>/.<name>.part`; only when the hash is the pin's is the file synced and renamed to `<dir>/<name>`, the name kb-install
// reads (and hashes again). Every failure removes the part file, writes one `update.download` audit row and rejects with a
// fixed `DownloadRefused` code; nothing unverified is ever under the final name.
import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { open, rename, rm } from 'node:fs/promises';
import { request as httpRequest } from 'node:http';
import type { IncomingMessage } from 'node:http';
import { join } from 'node:path';
import type { Duplex } from 'node:stream';
import { createGunzip } from 'node:zlib';
import type { Audit } from '../ports/audit.ts';
import type { Clock, Scheduler } from '../ports/clock.ts';
import { DOWNLOAD_LIMITS, SCAN_LIMITS, memberScanner, nextHop } from '../pure/binary-download.ts';
import type { DownloadCode, DownloadLimits } from '../pure/binary-download.ts';
import { archiveMember } from '../pure/runtime-lock.ts';
import type { PinnedBinary } from '../pure/runtime-lock.ts';
import { EgressRefused } from './egress.ts';
import type { Egress, EgressCode } from './egress.ts';

/** A download that did not produce a verified binary: a fixed code, never a host, a URL or a byte of the answer. */
export class DownloadRefused extends Error {
  readonly code: DownloadCode;

  constructor(code: DownloadCode, options?: ErrorOptions) {
    super(`binary download refused: ${code}`, options);
    this.name = 'DownloadRefused';
    this.code = code;
  }
}

/** The file being written. */
export interface PartFile {
  write(bytes: Uint8Array): Promise<void>;
  sync(): Promise<void>;
  close(): Promise<void>;
}

/** The filesystem the fetcher writes through (a port, so a test can make a write fail). */
export interface DownloadFiles {
  /** A new file; fails when anything (a file, a link) is already at `path`. */
  create(path: string): Promise<PartFile>;
  rename(from: string, to: string): Promise<void>;
  /** Removes `path`; nothing there is not an error. */
  remove(path: string): Promise<void>;
}

export const systemDownloadFiles: DownloadFiles = {
  create: async (path) => {
    const handle = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o640);
    return {
      write: async (bytes) => {
        let at = 0;
        while (at < bytes.length) at += (await handle.write(bytes, at, bytes.length - at)).bytesWritten;
      },
      sync: () => handle.sync(),
      close: () => handle.close(),
    };
  },
  rename: (from, to) => rename(from, to),
  remove: (path) => rm(path, { force: true }),
};

export interface FetchInput {
  /** H of the update the binary is for (the audit row's ref). */
  readonly release: string;
  readonly pin: PinnedBinary;
  /** `staging/<H>.bin`, made by the caller. */
  readonly dir: string;
}

export interface BinaryFetcher {
  /** Resolves once `<dir>/<name>` holds bytes whose sha256 is the pin's; otherwise rejects (a `DownloadRefused` for every
   * expected failure) with neither `<dir>/<name>` nor its part file written. */
  fetch(input: FetchInput): Promise<void>;
}

/** The fetcher of a process that downloads nothing: every download is refused `off`. */
export const refusingBinaryFetcher: BinaryFetcher = {
  fetch: () => Promise.reject(new DownloadRefused('off')),
};

export interface BinaryFetcherDeps {
  readonly egress: Egress;
  /** Sets each download's deadline. */
  readonly scheduler: Scheduler;
  readonly clock: Clock;
  readonly audit: Audit;
  /** Defaults to `systemDownloadFiles`. */
  readonly files?: DownloadFiles;
  /** Defaults to `DOWNLOAD_LIMITS`. */
  readonly limits?: DownloadLimits;
}

function gateCode(code: EgressCode): DownloadCode {
  switch (code) {
    case 'bad_url':
    case 'undeclared_host':
    case 'wrong_caller':
    case 'private_address':
      return 'host';
    case 'resolve_failed':
    case 'connect_failed':
      return 'unreachable';
    case 'connect_timeout':
      return 'timeout';
  }
}

/** A failure of the answer stream: zlib's own errors are a bad archive, anything else a connection that ended early. */
function streamRefusal(error: unknown): DownloadRefused {
  if (error instanceof DownloadRefused) return error;
  const code = error instanceof Error && 'code' in error && typeof error.code === 'string' ? error.code : '';
  return new DownloadRefused(code.startsWith('Z_') ? 'archive' : 'truncated', { cause: error });
}

/** Runs a filesystem step; its failure is `disk`. */
async function disk<T>(step: () => Promise<T>): Promise<T> {
  try {
    return await step();
  } catch (cause) {
    throw new DownloadRefused('disk', { cause });
  }
}

export function createBinaryFetcher(deps: BinaryFetcherDeps): BinaryFetcher {
  const files = deps.files ?? systemDownloadFiles;
  const limits = deps.limits ?? DOWNLOAD_LIMITS;

  /** One GET through the gate; resolves with the answer's head, its body still to come. */
  const get = async (url: URL, signal: AbortSignal): Promise<IncomingMessage> => {
    let socket: Duplex;
    try {
      socket = await deps.egress.open('update', url, signal);
    } catch (cause) {
      throw new DownloadRefused(cause instanceof EgressRefused ? gateCode(cause.code) : 'unreachable', { cause });
    }
    return new Promise((resolve, reject) => {
      let answer: IncomingMessage | undefined;
      const call = httpRequest(
        { method: 'GET', path: `${url.pathname}${url.search}`, headers: { host: url.host, 'user-agent': 'keybox-update', 'accept-encoding': 'identity', connection: 'close' }, setHost: false, createConnection: () => socket, signal },
        (res) => {
          answer = res;
          resolve(res);
        },
      );
      call.on('error', (cause) => {
        // After the head, the body reader sees the failure through the answer; before it, there is no answer.
        if (answer !== undefined) answer.destroy(cause);
        else {
          socket.destroy();
          reject(new DownloadRefused('unreachable', { cause }));
        }
      });
      call.end();
    });
  };

  /** The member's bytes from the answer into `file`, hashed as written; resolves with the sha256 hex. Everything from the
   * answer to the iteration is attached in one synchronous run, so no error or byte of the answer can come before a listener. */
  const unpack = async (res: IncomingMessage, pin: PinnedBinary, file: PartFile): Promise<string> => {
    let finished = false;
    try {
      const declared = Number(res.headers['content-length']);
      if (Number.isFinite(declared) && declared > limits.archiveBytes) throw new DownloadRefused('too_large');
      const gunzip = createGunzip();
      let served = 0;
      res.on('data', (chunk: Buffer) => {
        served += chunk.length;
        if (served > limits.archiveBytes) gunzip.destroy(new DownloadRefused('too_large'));
      });
      res.on('error', (error) => gunzip.destroy(error));
      res.on('close', () => {
        if (!res.complete && !finished) gunzip.destroy(new DownloadRefused('truncated'));
      });
      res.pipe(gunzip);
      const scanner = memberScanner(archiveMember(pin), SCAN_LIMITS);
      const hash = createHash('sha256');
      try {
        for await (const chunk of gunzip as AsyncIterable<Buffer>) {
          const step = scanner.push(chunk);
          if (step.kind === 'refused') throw new DownloadRefused(step.code);
          for (const bytes of step.data) {
            hash.update(bytes);
            await disk(() => file.write(bytes));
          }
          if (step.kind === 'done') {
            finished = true;
            return hash.digest('hex');
          }
        }
      } catch (error) {
        throw streamRefusal(error);
      }
      const last = scanner.end();
      throw new DownloadRefused(last.kind === 'refused' ? last.code : 'archive');
    } finally {
      finished = true;
      res.destroy();
    }
  };

  /** The part file, then the redirects and the body, all inside one deadline; the rename only for the pinned hash. */
  const download = async (pin: PinnedBinary, part: string, final: string): Promise<void> => {
    const abort = new AbortController();
    let timedOut = false;
    const cancel = deps.scheduler.after(limits.deadlineMs, () => {
      timedOut = true;
      abort.abort();
    });
    try {
      // Made before any request, so nothing waits on the disk while an answer is arriving.
      const file = await disk(() => files.create(part));
      let held = true;
      try {
        let url = new URL(pin.url);
        for (let followed = 0; ; followed += 1) {
          const res = await get(url, abort.signal);
          const hop = nextHop(url, res.statusCode ?? 0, res.headers.location, followed, limits.redirects);
          if (hop.kind === 'body') {
            if ((await unpack(res, pin, file)) !== pin.sha256) throw new DownloadRefused('hash');
            break;
          }
          res.destroy();
          if (hop.kind === 'refused') throw new DownloadRefused(hop.code);
          url = hop.url;
        }
        await disk(() => file.sync());
        held = false;
        await disk(() => file.close());
        await disk(() => files.rename(part, final));
      } catch (error) {
        // The part file goes whatever failed; a failure to remove it is the one reported (the original is its cause).
        await disk(async () => {
          if (held) await file.close();
          await files.remove(part);
        }).catch((cleanup: unknown) => {
          throw cleanup instanceof DownloadRefused ? new DownloadRefused('disk', { cause: error }) : cleanup;
        });
        throw error;
      }
    } catch (error) {
      throw timedOut && !(error instanceof DownloadRefused && error.code === 'disk') ? new DownloadRefused('timeout', { cause: error }) : error;
    } finally {
      cancel();
    }
  };

  return {
    async fetch({ release, pin, dir }) {
      try {
        await download(pin, join(dir, `.${pin.name}.part`), join(dir, pin.name));
      } catch (error) {
        deps.audit.append({ action: 'update.download', subject: release, at: deps.clock.now(), detail: { binary: pin.name, result: 'refused', code: error instanceof DownloadRefused ? error.code : 'internal' } });
        throw error;
      }
      deps.audit.append({ action: 'update.download', subject: release, at: deps.clock.now(), detail: { binary: pin.name, result: 'verified' } });
    },
  };
}
