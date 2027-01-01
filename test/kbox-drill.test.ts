// `kbox drill`: a release that must fail and be rolled back, made as a commit object without touching a branch, the index or the work tree.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { startNode, tempDir } from './kit/index.ts';
import { GIT_ENV, git, kboxHome, runKbox } from './support/kbox-box.ts';

const ROOT = new URL('..', import.meta.url).pathname;

test('the drill commit differs from HEAD in main-core alone, leaves the repository as it was, and its core exits at start', async (t) => {
  const dir = await tempDir(t);
  const repo = join(dir, 'repo');
  assert.equal(spawnSync('git', ['clone', '-q', '--depth', '1', `file://${ROOT}`, repo]).status, 0);
  writeFileSync(join(repo, 'src/main-core.ts'), `${readFileSync(join(repo, 'src/main-core.ts'), 'utf8')}// not committed\n`);
  writeFileSync(join(repo, 'staged.txt'), 'staged\n');
  git(repo, 'add', 'staged.txt');
  const state = (): string => [git(repo, 'status', '--porcelain'), git(repo, 'diff', '--cached'), git(repo, 'diff'), git(repo, 'for-each-ref'), git(repo, 'rev-parse', 'HEAD')].join('\n---\n');
  const before = state();

  const done = await runKbox(t, await kboxHome(t), ['drill', '--repo', repo], GIT_ENV);
  assert.equal(done.status, 0, done.stderr);
  const commit = /[0-9a-f]{40}/.exec(done.stdout)?.[0] ?? '';
  assert.equal(state(), before);
  assert.equal(git(repo, 'diff-tree', '-r', '--name-only', 'HEAD', commit), 'src/main-core.ts');
  assert.equal(git(repo, 'rev-parse', `${commit}^`), git(repo, 'rev-parse', 'HEAD'));
  assert.match(git(repo, 'log', '-1', '--format=%s', commit), /Key box drill: this version must fail and be rolled back/);

  const start = async (rev: string): Promise<{ status: number | null; stdout: string }> => {
    const tree = join(dir, rev);
    mkdirSync(tree);
    git(repo, 'archive', '--format=tar', '-o', `${tree}.tar`, rev);
    assert.equal(spawnSync('tar', ['-xf', `${tree}.tar`, '-C', tree]).status, 0);
    const env = { KB_STATE_DIR: join(tree, 'state'), KB_SOCKET: join(dir, `${rev.slice(0, 6)}.sock`), KB_INSTALL_RESULTS: join(tree, 'results'), KB_CURRENT: join(tree, 'current') };
    // A core that starts stays up: the bound ends it, and its line says it got that far.
    const run = spawnSync(process.execPath, [join(tree, 'src/main-core.ts')], { env, encoding: 'utf8', timeout: 15_000 });
    return { status: run.status, stdout: run.stdout };
  };
  const drilled = await start(commit);
  assert.notEqual(drilled.status, 0);
  assert.notEqual(drilled.status, null, 'it exits by itself');
  assert.equal(drilled.stdout.includes('listening'), false);
});

test('a core from HEAD does start, so the drill test can tell the two apart', async (t) => {
  const dir = await tempDir(t);
  const env = { KB_STATE_DIR: join(dir, 'state'), KB_SOCKET: join(dir, 'http.sock'), KB_INSTALL_RESULTS: join(dir, 'results'), KB_CURRENT: join(dir, 'current') };
  const core = startNode(t, [join(ROOT, 'src/main-core.ts')], dir, env);
  await core.ready('keybox core listening');
  assert.equal((await core.stop()).status, 0);
});
