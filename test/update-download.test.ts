// KBOX-6 (intake downloads): when an update's runtime.lock pins a binary whose sha256 differs from the running release's,
// core downloads it into staging/<H>.bin/<name> at intake and opens the approval only once it is verified; kb-install then
// installs exactly those bytes. A failed download opens nothing and leaves nothing staged; a second update while one is
// downloading is refused; a settle during the download leaves it alone. The download hosts are a loopback stand-in.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import type { ServerResponse } from 'node:http';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { createBinaryFetcher } from '../src/shell/binary-fetcher.ts';
import { FakeAudit } from './fakes/audit.ts';
import { TimedClock, waitUntil } from './kit/index.ts';
import { gz, nodeTar } from './support/binary-archives.ts';
import { body, standIn } from './support/download-world.ts';
import { CADDY_BIN, NODE_BIN, lockFor } from './support/install-world.ts';
import { gitGlobalHeader, tarOf } from './support/tar.ts';
import { COMMIT_C, updateWorld } from './support/update-world.ts';

const sha = (b: string | Uint8Array): string => createHash('sha256').update(b).digest('hex');
const NEW_NODE = Buffer.from('#!/bin/sh\necho fake node 24.12\n');
/** runtime.lock's Node URL as lockFor writes it. */
const NODE_PATH = 'nodejs.org/dist/v24.11.1/node-v24.11.1-linux-arm64.tar.gz';

const bundle = (lock: string, core = 'new core\n'): Uint8Array =>
  tarOf([gitGlobalHeader(COMMIT_C), { name: 'runtime.lock', body: lock }, { name: 'src/', type: '5' }, { name: 'src/main-core.ts', body: core }]);
const hashOf = (lock: string, core = 'new core\n'): string => sha(`0644 ${sha(lock)} runtime.lock\n0644 ${sha(core)} src/main-core.ts\n`);

async function world(t: TestContext) {
  const clock = new TimedClock(1_000);
  const server = await standIn(t, clock);
  const audit = new FakeAudit();
  const u = await updateWorld(t, { binaries: createBinaryFetcher({ egress: server.egress, scheduler: clock, clock, audit }) });
  const staged = (): string[] => readdirSync(u.iw.paths.staging).sort();
  return { ...u, server, audit, staged };
}

test('KBOX-6 an update pinning a new Node binary downloads it at intake into <H>.bin/node; after approval kb-install installs exactly those bytes', async (t) => {
  const { iw, w, post, server, staged } = await world(t);
  server.serve(NODE_PATH, body(gz(nodeTar(NEW_NODE))));
  const lock = lockFor(NEW_NODE, CADDY_BIN);
  const h = hashOf(lock);
  const reply = await post(bundle(lock));
  assert.equal(reply.status, 201, reply.body);
  assert.deepEqual(server.asked, [NODE_PATH], 'only the changed pin is fetched; Caddy is unchanged');
  assert.deepEqual(staged(), [h, `${h}.bin`]);
  assert.deepEqual(readdirSync(join(iw.paths.staging, `${h}.bin`)), ['node']);
  assert.deepEqual(readFileSync(join(iw.paths.staging, `${h}.bin`, 'node')), NEW_NODE);

  const { approval_id } = reply.json() as { approval_id: string };
  const item = (await w.queue()).find((q) => q.approval_id === approval_id);
  assert.ok(item);
  assert.equal((await w.decide(approval_id, 'approve', w.proofFor(item))).status, 200);
  await iw.run();
  assert.equal(iw.result(h), 'installed');
  assert.deepEqual(readFileSync(join(iw.paths.releases, h, 'bin/node')), NEW_NODE);
  assert.deepEqual(readFileSync(join(iw.paths.releases, h, 'bin/caddy')), CADDY_BIN, 'the unchanged binary came from the running release');
});

test('KBOX-6 a failed download refuses the intake with a fixed code, opens no approval, leaves neither <H> nor <H>.bin, and is audited', async (t) => {
  const { w, post, server, audit, staged } = await world(t);
  server.serve(NODE_PATH, body(gz(nodeTar(Buffer.from('not the pinned binary\n')))));
  const lock = lockFor(NEW_NODE, CADDY_BIN);
  const reply = await post(bundle(lock));
  assert.equal(reply.status, 422, reply.body);
  assert.deepEqual((reply.json() as { error: { code: string; detail?: { code: string } } }).error, { code: 'rejected', message: 'The value did not pass its checks.', detail: { code: 'download_hash' } });
  assert.deepEqual(await w.queue(), [], 'no approval was opened');
  assert.deepEqual(staged(), []);
  assert.deepEqual(
    audit.entries().map((e) => [e.action, e.subject, e.detail]),
    [['update.download', hashOf(lock), { binary: 'node', result: 'refused', code: 'hash' }]],
  );
});

test('KBOX-6 a second update while one is downloading is refused update_busy, a settle meanwhile keeps the first one\'s staging, and the first completes', async (t) => {
  const { post, updater, server, staged } = await world(t);
  let answer: ServerResponse | undefined;
  server.serve(NODE_PATH, (_req, res) => {
    answer = res;
  });
  const lock = lockFor(NEW_NODE, CADDY_BIN);
  const h = hashOf(lock);
  const first = post(bundle(lock));
  await waitUntil(() => answer !== undefined, 'the first intake to ask for its binary');

  const second = await post(bundle(lockFor(NODE_BIN, CADDY_BIN), 'another core\n'));
  assert.equal(second.status, 409, second.body);
  assert.deepEqual((second.json() as { error: { detail?: { code: string } } }).error.detail, { code: 'update_busy' });

  updater.settle();
  assert.deepEqual(staged(), [h, `${h}.bin`], 'prune leaves the intake in progress alone');

  const archive = gz(nodeTar(NEW_NODE));
  answer?.writeHead(200, { 'content-length': String(archive.length) });
  answer?.end(archive);
  const done = await first;
  assert.equal(done.status, 201, done.body);
  assert.deepEqual(staged(), [h, `${h}.bin`], 'nothing of the refused update was staged');
});

test('KBOX-6 an update whose pins equal the running lock downloads nothing and stages no <H>.bin', async (t) => {
  const { post, server, staged } = await world(t);
  const lock = lockFor(NODE_BIN, CADDY_BIN);
  assert.equal((await post(bundle(lock))).status, 201);
  assert.deepEqual(server.asked, []);
  assert.deepEqual(staged(), [hashOf(lock)]);
});

test('KBOX-6 a core with no fetcher wired refuses an update that pins a new binary download_off, never opening an approval it cannot install', async (t) => {
  const { w, post, iw } = await updateWorld(t);
  const reply = await post(bundle(lockFor(NEW_NODE, CADDY_BIN)));
  assert.equal(reply.status, 503, reply.body);
  assert.deepEqual((reply.json() as { error: { detail?: { code: string } } }).error.detail, { code: 'download_off' });
  assert.deepEqual(await w.queue(), []);
  assert.deepEqual(readdirSync(iw.paths.staging), []);
});
