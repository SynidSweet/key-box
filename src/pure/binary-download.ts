// KBOX-6: the pure half of downloading a new pinned binary. Core fetches the official archive a runtime.lock pin names,
// follows only the redirects decided here (the egress gate decides the hosts), and streams the unpacked archive through
// `memberScanner`, which finds the one member the bootstrap extracts and yields its bytes and nothing else. The shell
// (src/shell/binary-fetcher.ts) hashes those bytes and moves the file to its final name only when the hash is the pin's.
import { BLOCK, MAGIC, checksumOk, isZero, nameField, octal } from './tar.ts';
import type { ErrorCode } from './errors.ts';
import { BINARY_LIMIT } from './runtime-lock.ts';

/** Why a download did not produce a verified binary. One fixed code; never a host, a URL or a byte of the answer. */
export type DownloadCode =
  /** A URL or redirect the box may not follow: not https, or a host the egress gate does not list for `update`. */
  | 'host'
  /** More redirects than the limit (a loop ends here). */
  | 'redirects'
  /** An answer that is neither 200 nor a redirect with a Location. */
  | 'status'
  /** The archive, the unpacked archive or the binary is over its bound. */
  | 'too_large'
  /** The deadline passed. */
  | 'timeout'
  /** Resolving or connecting failed, or the connection broke before an answer. */
  | 'unreachable'
  /** The connection ended before the whole answer arrived. */
  | 'truncated'
  /** The answer is not a gzipped tar the scanner can read, or the member is not a regular file. */
  | 'archive'
  /** The archive holds no such member. */
  | 'missing'
  /** The member's sha256 is not the pinned one. */
  | 'hash'
  /** Writing, syncing, renaming or removing the file failed. */
  | 'disk'
  /** This process downloads nothing (no fetcher was wired). */
  | 'off';

export interface DownloadLimits {
  /** Bytes of the archive as served (compressed). */
  readonly archiveBytes: number;
  /** One binary, from the first connect to the file's rename. */
  readonly deadlineMs: number;
  /** Redirects followed before the answer must be the archive. */
  readonly redirects: number;
}

/** Node's arm64 archive is about 30 MB, Caddy's about 15 MB; ten minutes is 0.4 Mbit/s for the larger one. */
export const DOWNLOAD_LIMITS: DownloadLimits = { archiveBytes: 128 * 1024 * 1024, deadlineMs: 10 * 60_000, redirects: 3 };

export type Hop = { readonly kind: 'body' } | { readonly kind: 'follow'; readonly url: URL } | { readonly kind: 'refused'; readonly code: 'host' | 'redirects' | 'status' };

const REDIRECTS: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

/** What to do with an answer to `from`: read it (200), follow its redirect (`followed` redirects so far, at most `limit`),
 * or refuse. A relative Location is resolved against `from`; whether the next host may be reached is the egress gate's call. */
export function nextHop(from: URL, status: number, location: string | undefined, followed: number, limit: number): Hop {
  if (status === 200) return { kind: 'body' };
  if (!REDIRECTS.has(status) || location === undefined) return { kind: 'refused', code: 'status' };
  let url: URL;
  try {
    url = new URL(location, from);
  } catch {
    return { kind: 'refused', code: 'status' };
  }
  if (url.protocol !== 'https:') return { kind: 'refused', code: 'host' };
  if (followed >= limit) return { kind: 'refused', code: 'redirects' };
  return { kind: 'follow', url };
}

/** How an intake refuses when a download fails: a bad answer is `rejected`, a failure to fetch or store is `unavailable`. */
export function intakeRefusal(code: DownloadCode): { readonly error: Extract<ErrorCode, 'rejected' | 'unavailable'>; readonly detail: string } {
  switch (code) {
    case 'host':
    case 'redirects':
    case 'status':
    case 'too_large':
    case 'archive':
    case 'missing':
    case 'hash':
      return { error: 'rejected', detail: `download_${code}` };
    case 'timeout':
    case 'unreachable':
    case 'truncated':
    case 'disk':
    case 'off':
      return { error: 'unavailable', detail: `download_${code}` };
  }
}

// --- the member scanner -------------------------------------------------------------------------------------------------

export interface ScanLimits {
  /** The member's size (the binary bound kb-install also applies). */
  readonly memberBytes: number;
  /** Unpacked bytes read before the member ends (a gzip bomb ends here). */
  readonly unpackedBytes: number;
  /** One pax `x` or GNU `L` entry. */
  readonly headerBytes: number;
}

/** The binary bound is kb-install's; Node's archive unpacks to about 200 MB with its binary near the start. */
export const SCAN_LIMITS: ScanLimits = { memberBytes: BINARY_LIMIT, unpackedBytes: 1024 * 1024 * 1024, headerBytes: 64 * 1024 };

export type ScanRefusal = 'archive' | 'missing' | 'too_large';

/** `data` are the member's bytes found in this chunk, in order. `done` comes once, after the member's last byte. */
export type ScanStep =
  | { readonly kind: 'more'; readonly data: readonly Uint8Array[] }
  | { readonly kind: 'done'; readonly data: readonly Uint8Array[] }
  | { readonly kind: 'refused'; readonly code: ScanRefusal };

export interface MemberScanner {
  push(chunk: Uint8Array): ScanStep;
  /** The stream ended: refused `archive` inside an entry or header, `missing` between entries. */
  end(): ScanStep;
}

/** What the next real entry's header is overridden with (pax `path`, `size`; GNU `L`). */
interface Override {
  path?: string;
  size?: number;
}

type State =
  | { readonly at: 'header' }
  | { readonly at: 'skip'; left: number }
  | { readonly at: 'extended'; readonly kind: 'pax' | 'gnu'; readonly size: number; readonly bytes: Uint8Array[]; got: number }
  | { readonly at: 'member'; left: number }
  | { readonly at: 'over'; readonly step: ScanStep };

const utf8 = new TextDecoder('utf-8', { fatal: false });
const padded = (size: number): number => Math.ceil(size / BLOCK) * BLOCK;

/** `<len> <key>=<value>\n` records; undefined when any record is malformed. */
function paxRecords(bytes: Uint8Array): Map<string, string> | undefined {
  const out = new Map<string, string>();
  let at = 0;
  while (at < bytes.length) {
    const space = bytes.indexOf(0x20, at);
    if (space === -1) return undefined;
    const digits = utf8.decode(bytes.subarray(at, space));
    if (!/^[1-9][0-9]{0,8}$/.test(digits)) return undefined;
    const end = at + Number(digits);
    if (end > bytes.length || end <= space + 1 || bytes[end - 1] !== 0x0a) return undefined;
    const record = utf8.decode(bytes.subarray(space + 1, end - 1));
    const eq = record.indexOf('=');
    if (eq < 1) return undefined;
    out.set(record.slice(0, eq), record.slice(eq + 1));
    at = end;
  }
  return out;
}

/** The path a member name is compared as: no leading `./`, no trailing `/`. */
const plain = (name: string): string => name.replace(/^\.\//, '').replace(/\/$/, '');

/** POSIX ustar ("ustar\0" "00") has a prefix field; the GNU magic ("ustar  \0") keeps other fields there. */
const isPosix = (h: Uint8Array): boolean => h[262] === 0 && h[263] === 0x30 && h[264] === 0x30;

/**
 * A streaming reader of an unpacked tar that yields the bytes of the first regular file whose name is `member` and stops.
 * Entries before it are skipped by their sizes; pax `x` (`path`, `size`) and GNU `L` entries rename the entry after them;
 * an entry of another type under the member's name is refused, never followed.
 */
export function memberScanner(member: string, limits: ScanLimits): MemberScanner {
  const wanted = plain(member);
  let state: State = { at: 'header' };
  const header = new Uint8Array(BLOCK);
  let headerGot = 0;
  let override: Override = {};
  /** Unpacked bytes consumed before the current chunk. */
  let consumed = 0;

  const over = (step: ScanStep): ScanStep => {
    state = { at: 'over', step };
    return step;
  };
  const refuse = (code: ScanRefusal): ScanStep => over({ kind: 'refused', code });
  /** The state as the helpers above left it (they reassign it, which narrowing in `push` cannot see). */
  const current = (): State => state;
  const skip = (bytes: number): void => {
    state = bytes === 0 ? { at: 'header' } : { at: 'skip', left: bytes };
  };

  /** A whole pax or GNU long-name entry: sets the override for the next entry. */
  const onExtended = (kind: 'pax' | 'gnu', bytes: Uint8Array): ScanStep | undefined => {
    state = { at: 'header' };
    if (kind === 'gnu') {
      const end = bytes.indexOf(0);
      override = { ...override, path: utf8.decode(end === -1 ? bytes : bytes.subarray(0, end)) };
      return undefined;
    }
    const records = paxRecords(bytes);
    if (records === undefined) return refuse('archive');
    const path = records.get('path');
    const size = records.get('size');
    if (size !== undefined && !/^(0|[1-9][0-9]{0,15})$/.test(size)) return refuse('archive');
    override = { ...override, ...(path === undefined ? {} : { path }), ...(size === undefined ? {} : { size: Number(size) }) };
    return undefined;
  };

  /** One whole header block: sets the next state, or refuses. */
  const onHeader = (): ScanStep | undefined => {
    if (isZero(header)) return refuse('missing');
    if (!MAGIC.every((b, i) => header[257 + i] === b) || !checksumOk(header)) return refuse('archive');
    const type = header[156] ?? 0;
    const fieldSize = octal(header, 124, 12);
    if (type === 0x78 /* x */ || type === 0x4c /* L */) {
      if (fieldSize === undefined || fieldSize > limits.headerBytes) return refuse('archive');
      const kind = type === 0x78 ? 'pax' : 'gnu';
      if (fieldSize === 0) return onExtended(kind, new Uint8Array());
      state = { at: 'extended', kind, size: fieldSize, bytes: [], got: 0 };
      return undefined;
    }
    if (type === 0x67 /* g */ || type === 0x4b /* K */) {
      if (fieldSize === undefined) return refuse('archive');
      skip(padded(fieldSize));
      return undefined;
    }
    const size = override.size ?? fieldSize;
    const field = nameField(header, 0, 100);
    const prefix = isPosix(header) ? nameField(header, 345, 155) : new Uint8Array();
    if (size === undefined || field === undefined || prefix === undefined) return refuse('archive');
    const name = override.path ?? (prefix.length === 0 ? utf8.decode(field) : `${utf8.decode(prefix)}/${utf8.decode(field)}`);
    override = {};
    if (plain(name) !== wanted) {
      skip(padded(size));
      return undefined;
    }
    if (type !== 0x30 && type !== 0) return refuse('archive');
    if (size > limits.memberBytes) return refuse('too_large');
    if (size === 0) return over({ kind: 'done', data: [] });
    state = { at: 'member', left: size };
    return undefined;
  };

  const push = (chunk: Uint8Array): ScanStep => {
    if (state.at === 'over') return state.step;
    const data: Uint8Array[] = [];
    let at = 0;
    const step = ((): ScanStep | undefined => {
      while (at < chunk.length) {
        if (consumed + at > limits.unpackedBytes) return refuse('too_large');
        const s = current();
        switch (s.at) {
          case 'over':
            return s.step;
          case 'header': {
            const take = Math.min(BLOCK - headerGot, chunk.length - at);
            header.set(chunk.subarray(at, at + take), headerGot);
            headerGot += take;
            at += take;
            if (headerGot === BLOCK) {
              headerGot = 0;
              const next = onHeader();
              if (next !== undefined) return next;
            }
            break;
          }
          case 'skip': {
            const take = Math.min(s.left, chunk.length - at);
            s.left -= take;
            at += take;
            if (s.left === 0) state = { at: 'header' };
            break;
          }
          case 'extended': {
            const want = padded(s.size);
            const take = Math.min(want - s.got, chunk.length - at);
            s.bytes.push(chunk.subarray(at, at + take));
            s.got += take;
            at += take;
            if (s.got === want) {
              const whole = new Uint8Array(want);
              let o = 0;
              for (const b of s.bytes) {
                whole.set(b, o);
                o += b.length;
              }
              const next = onExtended(s.kind, whole.subarray(0, s.size));
              if (next !== undefined) return next;
            }
            break;
          }
          case 'member': {
            const take = Math.min(s.left, chunk.length - at);
            data.push(chunk.subarray(at, at + take));
            s.left -= take;
            at += take;
            if (s.left === 0) return consumed + at > limits.unpackedBytes ? refuse('too_large') : over({ kind: 'done', data });
            break;
          }
        }
      }
      return consumed + at > limits.unpackedBytes ? refuse('too_large') : undefined;
    })();
    consumed += chunk.length;
    return step ?? { kind: 'more', data };
  };

  const end = (): ScanStep => {
    if (state.at === 'over') return state.step;
    return refuse(state.at === 'header' && headerGot === 0 ? 'missing' : 'archive');
  };

  return { push, end };
}
