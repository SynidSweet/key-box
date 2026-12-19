// J4 (KBOX-6): an update bundle is taken in through POST /api/updates, approved on the phone through the real /app routes, and
// installed by the real kb-install logic (runInstaller over a temp tree with fake units); then a second bundle whose health check
// fails is approved and rolled back. Core's approval half and the installer run in this process, not as root: the installer is the
// same code the service runs, and its uid half (core cannot read root's files) is test/install-root.test.ts, which runs as root in
// the gate's container (SPLIT_FILE in loop/gate.sh). UNVERIFIED here: the real systemd restart and health check.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { createUpdater } from '../../src/shell/updater.ts';
import { drive } from '../kit/index.ts';
import { approveWorld } from '../support/approve-world.ts';
import type { World } from '../support/approve-world.ts';
import { CADDY_BIN, NODE_BIN, installWorld, lockFor } from '../support/install-world.ts';
import { gitGlobalHeader, tarOf } from '../support/tar.ts';

const COMMIT = 'c0ffee'.padEnd(40, '0');
const bundle = (core: string) => tarOf([gitGlobalHeader(COMMIT), { name: 'runtime.lock', body: lockFor(NODE_BIN, CADDY_BIN) }, { name: 'src/', type: '5' }, { name: 'src/main-core.ts', body: core }]);

test('J4 KBOX-6 KBOX-7 an approved bundle is installed and becomes the running release; a second approved bundle whose health check fails is rolled back, and an unapproved one is never installed', async (t) => {
  const iw = await installWorld(t);
  let world: World | undefined;
  const box = (): World => {
    if (world === undefined) throw new Error('the approval half is not up yet');
    return world;
  };
  const updater = createUpdater({
    stagingDir: iw.paths.staging,
    resultsDir: iw.paths.results,
    currentLink: iw.paths.current,
    propose: (input) => box().core.approvals.propose(input),
    approvals: () => box().core.approvals,
    events: { append: (kind, data) => box().parts.events.append(kind, data) },
  });
  const w = await approveWorld(t, { routes: updater.routes, executors: { install_update: updater.executor }, updateChanges: (action) => updater.changes(action) });
  world = w;
  iw.writeTrust([{ id: w.ownerId, a: w.owner }]);
  const control = w.token('mission-control', 'control');
  const driver = drive(join(w.stateDir, '..', 'http.sock'));
  const submit = (tar: Uint8Array) => driver.request({ method: 'POST', path: `/api/updates?commit=${COMMIT}`, headers: { 'x-kb-client-ip': '203.0.113.9', authorization: `Bearer ${control}`, 'content-type': 'application/x-tar' }, body: tar });
  const approve = async (approvalId: string): Promise<void> => {
    const item = (await w.queue()).find((q) => q.approval_id === approvalId);
    assert.ok(item, 'the bundle waits on the phone');
    assert.equal((await w.decide(approvalId, 'approve', w.proofFor(item))).status, 200);
  };
  const states = (): unknown[] => w.parts.events.after(0).filter((e) => e.kind === 'update.state').map((e) => e.data['state']);

  // Bundle one: submitted, approved, installed by root's installer, settled by core.
  const one = await submit(bundle('core one\n'));
  assert.equal(one.status, 201, one.body);
  const first = one.json() as { approval_id: string; hash: string; base: string };
  assert.equal(first.base, iw.h0);
  await iw.run();
  assert.equal(iw.result(first.hash), undefined, 'nothing is installed before the phone approves');
  assert.equal(iw.current(), iw.h0);
  await approve(first.approval_id);
  await iw.run();
  assert.equal(iw.result(first.hash), 'installed');
  assert.equal(iw.current(), first.hash);
  updater.settle();
  assert.equal(updater.release(), first.hash);
  assert.deepEqual(states().at(-1), 'installed');

  // Bundle two is staged over the new base but its health check fails: rolled back to bundle one, which stays running.
  const two = await submit(bundle('core two\n'));
  assert.equal(two.status, 201, two.body);
  const second = two.json() as { approval_id: string; hash: string; base: string };
  assert.equal(second.base, first.hash, 'the second bundle is over the release the first installed');
  await approve(second.approval_id);
  iw.units.healthy = false;
  await iw.run();
  assert.equal(iw.result(second.hash), 'rolled_back');
  assert.equal(iw.current(), first.hash, 'the box runs the release it had');
  assert.equal(existsSync(join(iw.paths.releases, second.hash)), false, 'the bad release is removed');
  updater.settle();
  assert.deepEqual(states().at(-1), 'rolled_back');
  assert.equal(updater.release(), first.hash);
});
