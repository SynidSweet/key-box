// The one module of `kbox` that runs git: the archive of a commit, and the drill commit. Neither touches a branch, the index or the
// work tree.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { osErrorCode } from '../../src/pure/errors.ts';

export type Git<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly why: string };

const OUTPUT_LIMIT = 64 * 1024 * 1024;

function git(env: NodeJS.ProcessEnv, repo: string, args: readonly string[], input?: Uint8Array): Git<Buffer> {
  // Variables that would point git at another repository or index than the one named are dropped.
  const { GIT_DIR: _dir, GIT_WORK_TREE: _tree, ...rest } = env;
  const done = spawnSync('git', ['-C', repo, '-c', 'core.autocrlf=false', '-c', 'core.eol=lf', ...args], { env: rest, maxBuffer: OUTPUT_LIMIT, ...(input === undefined ? {} : { input }) });
  if (done.error !== undefined) return { ok: false, why: `git could not be run (${osErrorCode(done.error) ?? 'unknown fault'})` };
  if (done.status !== 0) return { ok: false, why: `git ${args[0] ?? ''} failed: ${done.stderr.toString('utf8').split('\n')[0] ?? ''}` };
  return { ok: true, value: done.stdout };
}

const line = (result: Git<Buffer>): Git<string> => (result.ok ? { ok: true, value: result.value.toString('utf8').trim() } : result);

/** The tar of the tracked files of `commit`, which must be a commit this repository holds. */
export function archive(env: NodeJS.ProcessEnv, repo: string, commit: string): Git<Buffer> {
  const type = line(git(env, repo, ['cat-file', '-t', commit]));
  if (!type.ok || type.value !== 'commit') return { ok: false, why: `${repo} holds no commit ${commit}` };
  return git(env, repo, ['archive', '--format=tar', commit]);
}

const MAIN_CORE = 'src/main-core.ts';
const EXIT = 'process.exit(1); // Key box drill: this version exits at start, on purpose.\n';
export const DRILL_MESSAGE = 'Key box drill: this version must fail and be rolled back';

/** A commit on top of HEAD whose core exits at start, made with an index of its own. Gives its id. */
export function drillCommit(env: NodeJS.ProcessEnv, repo: string): Git<string> {
  const head = line(git(env, repo, ['rev-parse', '--verify', 'HEAD^{commit}']));
  if (!head.ok) return head;
  const listed = line(git(env, repo, ['ls-tree', '--full-tree', head.value, MAIN_CORE]));
  if (!listed.ok) return listed;
  const [mode, type, blob] = listed.value.split(/\s+/);
  if (mode === undefined || type !== 'blob' || blob === undefined) return { ok: false, why: `HEAD of ${repo} has no ${MAIN_CORE}: it is not the key box repository` };
  const source = git(env, repo, ['cat-file', 'blob', blob]);
  if (!source.ok) return source;
  const changed = line(git(env, repo, ['hash-object', '-w', '--stdin'], Buffer.concat([Buffer.from(EXIT), source.value])));
  if (!changed.ok) return changed;
  const scratch = mkdtempSync(join(tmpdir(), 'kbox-drill-'));
  try {
    const own = { ...env, GIT_INDEX_FILE: join(scratch, 'index') };
    const read = git(own, repo, ['read-tree', head.value]);
    if (!read.ok) return read;
    const updated = git(own, repo, ['update-index', '--cacheinfo', `${mode},${changed.value},${MAIN_CORE}`]);
    if (!updated.ok) return updated;
    const tree = line(git(own, repo, ['write-tree']));
    if (!tree.ok) return tree;
    return line(git(own, repo, ['commit-tree', tree.value, '-p', head.value, '-m', DRILL_MESSAGE]));
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}
