// KBOX-6, core's half of an update. `POST /api/updates` takes the tar, computes H itself, keeps the tree in its own staging
// directory and opens one `install_update` approval {install: H, commit: C, base: H0}. On approval it checks that `current`
// is still H0 and writes `<H>.request` for kb-install with the proof the phone sent; core itself writes nothing under
// /opt/keybox. Before it opens the approval, the intake downloads each new pinned binary into `<H>.bin` and verifies it
// (binary-fetcher.ts); a failed download opens nothing. `settle` reads root's answer and emits `update.state`.
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative } from 'node:path';
import type { EventLog } from '../ports/events.ts';
import type { Action } from '../pure/actions.ts';
import { ApiError } from '../pure/errors.ts';
import { parseRootResult } from '../pure/install-request.ts';
import type { InstallRequest } from '../pure/install-request.ts';
import { RELEASE_HASH, RELEASE_LIMITS, countChanges, fileSha256, releaseHash } from '../pure/release-hash.ts';
import type { HashedFile } from '../pure/release-hash.ts';
import { newPins, parseRuntimeLock } from '../pure/runtime-lock.ts';
import type { UpdateChanges } from '../pure/words.ts';
import { parseTar } from '../pure/tar.ts';
import type { TarEntry } from '../pure/tar.ts';
import { intakeRefusal } from '../pure/binary-download.ts';
import type { Requester } from '../pure/slots.ts';
import type { Approvals, Executor, Proposed } from './approvals.ts';
import type { Route } from './http.ts';
import { DownloadRefused, refusingBinaryFetcher } from './binary-fetcher.ts';
import type { BinaryFetcher } from './binary-fetcher.ts';
import { markSettled, writeRootRequest } from './trust-installer.ts';

export const TAR_TYPE = 'application/x-tar';
/** The tar body: 20 MiB of file bytes plus a header and padding per entry and the end blocks. */
/** What core stages for an install: the tree `<H>` and the new binaries `<H>.bin`. */
const STAGED = /^([0-9a-f]{64})(?:\.bin)?$/;
const TAR_BODY_LIMIT = RELEASE_LIMITS.totalBytes + (RELEASE_LIMITS.entries + 3) * 1024;

export interface UpdaterDeps {
  /** `/var/lib/keybox/staging` (core's own). */
  readonly stagingDir: string;
  /** `/var/lib/keybox-install` (root's; core only reads). */
  readonly resultsDir: string;
  /** `/opt/keybox/current`. */
  readonly currentLink: string;
  readonly propose: (input: { readonly action: Action; readonly requester: Requester }) => Proposed;
  readonly approvals: () => Pick<Approvals, 'pending' | 'waiting' | 'executed'>;
  readonly events: Pick<EventLog, 'append'>;
  /** Downloads each new pinned binary at intake. Without one, an update that pins a new binary is refused `download_off`. */
  readonly binaries?: BinaryFetcher;
}

export interface Updater {
  readonly routes: readonly Route[];
  readonly executor: Executor;
  /** H0: the release `current` points at; throws when `current` is not a release. */
  release(): string;
  /** H0, or undefined when `current` is missing or not a release (a development run). */
  running(): string | undefined;
  /** Reads root's answers to the installs it waits for; emits `update.state` and ends each approval. */
  settle(): void;
  /** What an install changes against the release it replaces, for its page (KBOX-6). */
  changes(action: Extract<Action, { readonly kind: 'install_update' }>): UpdateChanges | undefined;
}

export function createUpdater(deps: UpdaterDeps): Updater {
  const running = (): string | undefined => {
    if (!existsSync(deps.currentLink)) return undefined;
    const target = realpathSync(deps.currentLink);
    const h0 = basename(target);
    return RELEASE_HASH.test(h0) && basename(dirname(target)) === 'releases' ? h0 : undefined;
  };
  const release = (): string => {
    const h0 = running();
    if (h0 === undefined) throw new Error('current is not a release');
    return h0;
  };

  const stage = (h: string, entries: ReturnType<typeof parseTar> & { ok: true }): void => {
    const dir = join(deps.stagingDir, h);
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true, mode: 0o750 });
    for (const e of entries.entries) {
      const path = join(dir, e.path);
      if (e.kind === 'dir') mkdirSync(path, { recursive: true, mode: 0o750 });
      else {
        mkdirSync(dirname(path), { recursive: true, mode: 0o750 });
        writeFileSync(path, e.bytes, { mode: 0o640 });
        chmodSync(path, e.executable ? 0o750 : 0o640);
      }
    }
  };

  const fetcher = deps.binaries ?? refusingBinaryFetcher;
  /** The update an intake is staging and downloading now: one at a time, and `prune` leaves it alone. */
  let taking: string | undefined;

  /** The running release's lock; undefined when it is missing or does not parse (then every pin is new, as kb-install sees it). */
  const runningLock = (h0: string): ReturnType<typeof parseRuntimeLock> => {
    const file = join(dirname(realpathSync(deps.currentLink)), h0, 'runtime.lock');
    return existsSync(file) ? parseRuntimeLock(readFileSync(file, 'utf8')) : undefined;
  };

  /** KBOX-6: each pinned binary whose hash differs from the running release's goes to `<H>.bin/<name>`, verified. A bundle
   * whose lock is missing or bad downloads nothing: kb-install refuses it `lock`. */
  const download = async (h: string, h0: string, entries: readonly TarEntry[]): Promise<void> => {
    const dir = join(deps.stagingDir, `${h}.bin`);
    rmSync(dir, { recursive: true, force: true });
    const lockEntry = entries.find((e) => e.kind === 'file' && e.path === 'runtime.lock');
    const lock = lockEntry?.kind === 'file' ? parseRuntimeLock(Buffer.from(lockEntry.bytes).toString('utf8')) : undefined;
    const wanted = lock === undefined ? [] : newPins(lock, runningLock(h0));
    if (wanted.length === 0) return;
    mkdirSync(dir, { mode: 0o750 });
    for (const pin of wanted) await fetcher.fetch({ release: h, pin, dir });
  };

  const intakeRoute: Route = {
    method: 'POST',
    path: '/api/updates',
    surface: 'api',
    scope: 'control',
    open: false,
    takesBody: false,
    rawBody: { type: TAR_TYPE, limit: TAR_BODY_LIMIT },
    run: async (input) => {
      const commit = input.query.get('commit');
      if (commit === null || !/^[0-9a-f]{40}$/.test(commit) || [...input.query.keys()].length !== 1) throw new ApiError('bad_request');
      const parsed = parseTar(input.raw ?? new Uint8Array());
      if (!parsed.ok) throw new ApiError('bad_request', parsed.code);
      const h = releaseHash(parsed.entries.flatMap((e) => (e.kind === 'file' ? [{ path: e.path, executable: e.executable, sha256: fileSha256(e.bytes) }] : [])));
      const h0 = release();
      if (h === h0) throw new ApiError('conflict', 'already_current');
      if (taking !== undefined) throw new ApiError('conflict', 'update_busy');
      taking = h;
      try {
        stage(h, parsed);
        await download(h, h0, parsed.entries);
      } catch (error) {
        // Nothing of a failed intake stays: no tree, no binary, and no approval is opened.
        rmSync(join(deps.stagingDir, h), { recursive: true, force: true });
        rmSync(join(deps.stagingDir, `${h}.bin`), { recursive: true, force: true });
        if (!(error instanceof DownloadRefused)) throw error;
        const refusal = intakeRefusal(error.code);
        throw new ApiError(refusal.error, refusal.detail);
      } finally {
        taking = undefined;
      }
      const proposed = deps.propose({ action: { kind: 'install_update', install: h, commit, base: h0 }, requester: { kind: 'token', label: input.actor } });
      return { status: 201, json: { approval_id: proposed.approval_id, hash: h, base: h0 } };
    },
  };

  const executor: Executor = (approval) => {
    const action = approval.action;
    if (action.kind !== 'install_update' || approval.proof === undefined) return Promise.resolve({ result: 'failed', reason: 'wrong_kind' });
    if (release() !== action.base) return Promise.resolve({ result: 'failed', reason: 'base_moved' });
    const request: InstallRequest = { kind: 'install', install: action.install, commit: action.commit, base: action.base, approval: approval.proof };
    writeRootRequest(deps.stagingDir, action.install, request);
    deps.events.append('update.state', { approval_id: approval.approvalId, state: 'pending' });
    return Promise.resolve({ result: 'waiting' });
  };

  /** The files of a release tree on disk, hashed; `bin/` (the pinned binaries, never in a bundle) is left out. */
  const treeFiles = (dir: string): HashedFile[] =>
    readdirSync(dir, { recursive: true, withFileTypes: true })
      .filter((e) => e.isFile())
      .map((e) => {
        const file = join(e.parentPath, e.name);
        return { path: relative(dir, file), executable: (statSync(file).mode & 0o100) !== 0, sha256: fileSha256(readFileSync(file)) };
      })
      .filter((f) => f.path !== 'bin' && !f.path.startsWith('bin/'));
  const lockOf = (files: readonly HashedFile[], dir: string): ReturnType<typeof parseRuntimeLock> =>
    files.some((f) => f.path === 'runtime.lock') ? parseRuntimeLock(readFileSync(join(dir, 'runtime.lock'), 'utf8')) : undefined;
  const counted = new Map<string, UpdateChanges>();

  /** What an install changes against the release it would replace, for its page; undefined when either tree is gone. */
  const changes = (action: Extract<Action, { readonly kind: 'install_update' }>): UpdateChanges | undefined => {
    const key = `${action.install} ${action.base}`;
    const known = counted.get(key);
    if (known !== undefined) return known;
    if (!existsSync(deps.currentLink)) return undefined;
    const staged = join(deps.stagingDir, action.install);
    const base = join(dirname(realpathSync(deps.currentLink)), action.base);
    if (!existsSync(staged) || !existsSync(base)) return undefined;
    const after = treeFiles(staged);
    const before = treeFiles(base);
    const binaries = newPins(lockOf(after, staged) ?? [], lockOf(before, base)).map((b) => ({ name: b.name, version: b.version, sha256: b.sha256, url: b.url }));
    const result = { ...countChanges(before, after), binaries };
    counted.set(key, result);
    return result;
  };

  /** Removes every staged tree and `<H>.bin` no install proposal still needs: one is pending (the slot holds one) or
   * approved and waiting for root. Settled, denied, expired and replaced proposals leave nothing behind. */
  const prune = (): void => {
    if (!existsSync(deps.stagingDir)) return;
    const approvals = deps.approvals();
    const needed = new Set([...approvals.pending('install_update'), ...approvals.waiting('install_update')].flatMap((a) => (a.action.kind === 'install_update' ? [a.action.install] : [])));
    for (const name of readdirSync(deps.stagingDir)) {
      const h = STAGED.exec(name)?.[1];
      if (h !== undefined && h !== taking && !needed.has(h)) rmSync(join(deps.stagingDir, name), { recursive: true, force: true });
    }
  };

  const settle = (): void => {
    const approvals = deps.approvals();
    for (const w of approvals.waiting('install_update')) {
      if (w.action.kind !== 'install_update') continue;
      const file = join(deps.resultsDir, `${w.action.install}.result`);
      // A result older than this approval answers an earlier request for the same H (a rolled-back try).
      if (!existsSync(file) || statSync(file).mtimeMs < w.decidedAt) continue;
      const result = parseRootResult(readFileSync(file, 'utf8'));
      if (result === 'installed' || result === 'rolled_back') {
        deps.events.append('update.state', { approval_id: w.approvalId, state: result });
        approvals.executed(w.approvalId, result === 'installed' ? 'done' : 'failed', result === 'installed' ? 'ok' : 'rolled_back');
      } else if (result === 'failed:interrupted') approvals.executed(w.approvalId, 'failed', 'interrupted');
      else approvals.executed(w.approvalId, 'failed', result?.startsWith('refused:') === true ? result.slice('refused:'.length) : 'bad_result');
      markSettled(deps.stagingDir, w.action.install);
    }
    prune();
  };

  return { routes: [intakeRoute], executor, release, running, settle, changes };
}
