// `kbox update`: the archive of one commit goes to the box, the version hash is computed here too and must agree, and `--wait` follows
// the approval to its end across the box's restart. The real core up to the open approval; a scripted box for what it cannot be made to do.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { main } from '../scripts/kbox/cli.ts';
import { systemDeps } from '../scripts/kbox.ts';
import type { Exchange, Transport } from '../scripts/kbox/transport.ts';
import { releaseHashOf, parseTar } from '../src/pure/tar.ts';
import { tempDir } from './kit/index.ts';
import { MADE_UP_PASS, fakeBox, git, kboxHome, refusal, repoOf, runKbox, startKbox, tlsFront } from './support/kbox-box.ts';
import type { FakeAnswer, FakeRequest } from './support/kbox-box.ts';
import { updateWorld } from './support/update-world.ts';

const TREE_HASH = new URL('../scripts/release-hash-tree.ts', import.meta.url).pathname;
const FILES = { 'src/main-core.ts': 'export {};\n', 'deploy/run.sh': '#!/bin/sh\n', [`docs/${'long'.repeat(20)}/${'name'.repeat(20)}.md`]: 'deep\n', 'docs/blå bær.md': 'text\n' };

/** H of the commit's archive, extracted and read by the release tooling. */
async function treeHash(t: TestContext, repo: string, commit: string): Promise<string> {
  const out = await tempDir(t);
  const tree = join(out, 'tree');
  mkdirSync(tree);
  git(repo, 'archive', '--format=tar', '-o', join(out, 'a.tar'), commit);
  assert.equal(spawnSync('tar', ['-xf', join(out, 'a.tar'), '-C', tree]).status, 0);
  const run = spawnSync(process.execPath, [TREE_HASH, tree], { encoding: 'utf8' });
  assert.equal(run.status, 0, run.stderr);
  return run.stdout.split(' ')[0] ?? '';
}

test('update opens the install approval on the real box, with the hash the release tooling computes and the sentence the phone shows', async (t) => {
  const { w } = await updateWorld(t);
  const repo = await repoOf(t, FILES, ['deploy/run.sh']);
  const home = await kboxHome(t);
  home.writePass(await tlsFront(t, home, join(w.stateDir, '..', 'http.sock')), w.token('desk', 'control'));
  const done = await runKbox(t, home, ['update', repo.commit, '--repo', repo.dir]);
  assert.equal(done.status, 0, done.stderr);
  const h = await treeHash(t, repo.dir, repo.commit);
  assert.match(done.stdout, new RegExp(h));
  const [item] = await w.queue();
  assert.equal(item?.title, `Install key box version ${h.slice(0, 12)}`);
  assert.match(done.stdout, new RegExp(item?.title ?? 'none'));
});

test('update refuses a commit this repository does not hold and sends nothing', async (t) => {
  const repo = await repoOf(t, FILES);
  const home = await kboxHome(t);
  const box = await fakeBox(t, home, () => 'drop');
  home.writePass(box.origin, MADE_UP_PASS);
  for (const commit of ['0'.repeat(40), git(repo.dir, 'rev-parse', 'HEAD^{tree}')]) {
    const done = await runKbox(t, home, ['update', commit, '--repo', repo.dir]);
    assert.equal(done.status, 1, done.stderr);
  }
  assert.equal(box.requests.length, 0);
});

const ID = 'apr_AAAAAAAAAAAAAAAA';
const META = { cursor: 7, box: { release: 'a'.repeat(64), epoch: '0123abcd' }, keys: [], machines: [], approvals: [] };

/** A box that takes the update under `hash` (the archive's own unless given) and then answers the event polls from `polls`, in order. */
async function scripted(t: TestContext, polls: readonly FakeAnswer[], over: { readonly hash?: string; readonly post?: FakeAnswer } = {}) {
  const repo = await repoOf(t, FILES);
  const home = await kboxHome(t);
  let poll = 0;
  const answer = (r: FakeRequest): FakeAnswer => {
    if (r.target === '/api/meta') return { status: 200, json: META };
    if (r.method === 'POST') {
      const parsed = parseTar(r.body);
      assert.ok(parsed.ok);
      return over.post ?? { status: 201, json: { approval_id: ID, hash: over.hash ?? releaseHashOf(parsed.entries), base: 'a'.repeat(64) } };
    }
    return polls[poll++] ?? refusal(400, 'bad_request');
  };
  const box = await fakeBox(t, home, answer);
  home.writePass(box.origin, MADE_UP_PASS);
  return { box, run: (...flags: string[]) => runKbox(t, home, ['update', repo.commit, '--repo', repo.dir, ...flags]) };
}

const batch = (cursor: number, ...events: readonly (readonly [string, object])[]): FakeAnswer => ({ status: 200, json: { cursor, events: events.map(([kind, data], i) => ({ seq: cursor - events.length + i + 1, at: 1, kind, data: { approval_id: ID, ...data } })) } });
const OPENED = ['approval.opened', { revision: 1 }] as const;

test('update says loudly when the box computed another hash, and to deny it on the phone', async (t) => {
  const { run } = await scripted(t, [], { hash: 'b'.repeat(64) });
  const done = await run('--wait');
  assert.equal(done.status, 1);
  assert.match(done.stderr, /deny it on the phone/i);
});

test('update whose answer is lost is exit 3 and says to look with status', async (t) => {
  const { run } = await scripted(t, [], { post: 'drop' });
  const done = await run();
  assert.equal(done.status, 3);
  assert.match(done.stderr, /kbox status/);
});

test('update of the running version is a refusal', async (t) => {
  const { run } = await scripted(t, [], { post: refusal(409, 'conflict', { code: 'already_current' }) });
  const done = await run();
  assert.equal(done.status, 1);
  assert.match(done.stderr, /already_current/);
});

test('--wait rides out the restart and ends 0 when the box says installed, asking from the cursor before the send', async (t) => {
  const { box, run } = await scripted(t, [
    batch(9, OPENED, ['approval.decided', { decision: 'approved' }]),
    'drop',
    'proxy',
    refusal(503, 'unavailable'),
    batch(11, ['update.state', { state: 'pending' }], ['update.state', { state: 'installed' }]),
  ]);
  const done = await run('--wait');
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /installed/i);
  const polls = box.requests.filter((r) => r.target.startsWith('/api/events')).map((r) => r.target);
  assert.equal(polls[0], '/api/events?since=7&epoch=0123abcd');
  assert.equal(polls.at(-1), '/api/events?since=9&epoch=0123abcd');
});

for (const [name, events, words] of [
  ['rolled back', [['update.state', { state: 'rolled_back' }], ['approval.executed', { result: 'failed', reason_code: 'rolled_back' }]], /back on the earlier version/],
  ['denied', [['approval.decided', { decision: 'denied' }]], /denied/],
  ['expired', [['approval.decided', { decision: 'expired' }]], /expired/],
  ['refused', [['approval.executed', { result: 'failed', reason_code: 'late' }]], /late/],
  ['replaced', [['approval.opened', { revision: 2 }]], /newer/],
] as const) {
  test(`--wait ends 1 when the update is ${name}`, async (t) => {
    const { run } = await scripted(t, [batch(8, OPENED), batch(10, ...events)]);
    const done = await run('--wait');
    assert.equal(done.status, 1, done.stdout);
    assert.match(`${done.stdout}${done.stderr}`, words);
  });
}

test('--wait that can no longer follow (the pass is refused) is exit 3, not an outcome', async (t) => {
  const { run } = await scripted(t, [refusal(401, 'unauthorized')]);
  const done = await run('--wait');
  assert.equal(done.status, 3);
});

test('--wait ends with exit 3 when the box stays away for 20 minutes, longer than any install and its rollback take, and an answer in between starts the count anew', async (t) => {
  const repo = await repoOf(t, FILES);
  const home = await kboxHome(t);
  home.writePass('https://box.example', MADE_UP_PASS);
  const lines: string[] = [];
  const MINUTE = 60_000;
  let now = 0;
  const json = (status: number, value: object): Exchange => ({ kind: 'answer', status, version: '1', body: Buffer.from(JSON.stringify(value)) });
  const send: Transport = (sending) => {
    if (sending.path === '/api/meta') return Promise.resolve(json(200, META));
    if (sending.method === 'POST') {
      const parsed = parseTar(Buffer.from(sending.body ?? new Uint8Array()));
      assert.ok(parsed.ok);
      return Promise.resolve(json(201, { approval_id: ID, hash: releaseHashOf(parsed.entries), base: 'a'.repeat(64) }));
    }
    now += MINUTE; // what one failed question costs at most
    return Promise.resolve(now > 15 * MINUTE && now <= 16 * MINUTE ? json(200, { cursor: 8, events: [] }) : { kind: 'not_sent', why: 'ECONNREFUSED' });
  };
  const say = (line: string): void => void lines.push(line);
  const deps = { ...systemDeps(), env: { KBOX_HOME: home.dir, PATH: process.env['PATH'] }, out: say, err: say, now: () => now, sleep: (ms: number) => Promise.resolve(void (now += ms)), onInterrupt: () => () => undefined, send };
  assert.equal(await main(['update', repo.commit, '--repo', repo.dir, '--wait'], deps), 3, lines.join('\n'));
  assert.ok(now > 36 * MINUTE && now < 39 * MINUTE, `gave up at ${now / MINUTE} minutes`);
  assert.match(lines.join('\n'), /not known.*kbox status/s);
});

test('--wait ignores the events of other approvals', async (t) => {
  const other = { status: 200, json: { cursor: 9, events: [{ seq: 9, at: 1, kind: 'approval.decided', data: { approval_id: 'apr_BBBBBBBBBBBBBBBB', decision: 'denied' } }] } } as const;
  const { run } = await scripted(t, [other, batch(10, ['update.state', { state: 'installed' }])]);
  assert.equal((await run('--wait')).status, 0);
});

for (const [healthy, exit, words] of [
  [true, 0, /is installed/],
  [false, 1, /back on the earlier version/],
] as const) {
  test(`--wait on the real box follows the approval through root's install (healthy: ${String(healthy)}) to exit ${exit}`, async (t) => {
    const { iw, w, updater } = await updateWorld(t);
    iw.units.healthy = healthy;
    // Root takes a release only with a lock; the running release's own pins need no download.
    const repo = await repoOf(t, { ...FILES, 'runtime.lock': readFileSync(join(iw.paths.current, 'runtime.lock'), 'utf8') });
    const home = await kboxHome(t);
    home.writePass(await tlsFront(t, home, join(w.stateDir, '..', 'http.sock')), w.token('desk', 'control'));
    const running = startKbox(t, home, ['update', repo.commit, '--repo', repo.dir, '--wait']);
    await running.waitFor('Approve it on the phone');
    const [item] = await w.queue();
    assert.ok(item);
    assert.equal((await w.decide(item.approval_id, 'approve', w.proofFor(item))).status, 200);
    await iw.run();
    updater.settle();
    const done = await running.done;
    assert.equal(done.status, exit, `${done.stdout}${done.stderr}`);
    assert.match(`${done.stdout}${done.stderr}`, words);
  });
}
