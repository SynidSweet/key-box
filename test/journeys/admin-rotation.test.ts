// J1: box setup, then a rotation of an ADMIN key approved on the phone, through the real /setup, /app and /api routes. Core's
// approval half and rotation run in this process: the real TrustPort is root's kb-install, which no unprivileged process can
// answer, so setup of a separately started core is not reachable here (UNVERIFIED: the real TrustPort half of setup).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { bytesOf, listAll } from '../kit/index.ts';
import { softApprover } from '../kit/approver.ts';
import { registerAt, setupCodeFrom } from '../support/approve-world.ts';
import { adminBox } from './admin-box.ts';

const HOUR = 3600_000;
const KEYREF = 'fake/shop/FAKE_ADMIN_KEY';

test('J1 KBOX-49 KBOX-7 KBOX-15 KBOX-34 after setup an admin key is added and rotated only by phone approvals: nothing runs before the approval, an unknown phone cannot approve, the owner can, and the old key is ended after the grace', async (t) => {
  const w = await adminBox(t);
  const live = async (): Promise<number> => (await listAll(w.platform.lister, w.platform.master())).length;
  const valueOf = async (gen: number): Promise<string> => Buffer.from(await bytesOf(w.parts.vault.lend(KEYREF, gen))).toString('utf8');

  // Setup: the code root made, the owner's passkey.
  w.codes.writeSetupCode(false);
  const owner = softApprover();
  const setup = await registerAt(w, '/setup', setupCodeFrom(w.console), owner);
  assert.equal(setup.status, 201, setup.body);
  assert.equal(w.core.approvers.count(), 1);

  // An admin key is requested: 202 and an approval, nothing issued; the phone approves and the key is issued.
  const add = await w.api('/api/keys', { platform: 'fake', name: 'FAKE_ADMIN_KEY', projects: ['shop'], scope: { items: ['admin'] } });
  assert.equal(add.status, 202, add.body);
  assert.equal(await live(), 0, 'nothing is issued before the approval');
  const addItem = (await w.queue(owner)).find((q) => q.kind === 'add_key');
  assert.ok(addItem);
  const approvedAdd = await w.decide(addItem.approval_id, 'approve', w.proofFor(addItem, owner));
  assert.equal(approvedAdd.status, 200, approvedAdd.body);
  assert.equal(w.parts.meta.snapshot().keys.find((k) => k.keyref === KEYREF)?.class, 'admin');
  const oldValue = await valueOf(1);
  assert.equal(await live(), 1);

  // A rotation is requested: 202, and no run before the phone approves.
  const asked = await w.api('/api/rotations', { keyref: KEYREF });
  assert.equal(asked.status, 202, asked.body);
  assert.equal(w.rotation.store.activeRunOf(KEYREF), undefined);
  const item = (await w.queue(owner)).find((q) => q.kind === 'rotate_key');
  assert.ok(item);

  // A phone the box does not know cannot approve it.
  const refused = await w.decide(item.approval_id, 'approve', w.proofFor(item, softApprover()));
  assert.ok(refused.status >= 400 && refused.status < 500, `${refused.status} ${refused.body}`);
  assert.equal(w.rotation.store.activeRunOf(KEYREF), undefined, 'a refused proof starts nothing');

  // The owner approves on a fresh queue read (the refused attempt spent the nonce): the run makes generation 2, and the old key lives through the grace.
  const again = (await w.queue(owner)).find((q) => q.approval_id === item.approval_id);
  assert.ok(again);
  const approved = await w.decide(again.approval_id, 'approve', w.proofFor(again, owner));
  assert.equal(approved.status, 200, approved.body);
  await w.rotation.orchestrator.idle();
  assert.equal(w.rotation.store.key(KEYREF)?.genCurrent, 2);
  assert.notEqual(await valueOf(2), oldValue);
  assert.equal(await live(), 2, 'both keys live during the grace');

  w.clock.advance(25 * HOUR);
  await w.rotation.orchestrator.idle();
  assert.equal(w.rotation.store.activeRunOf(KEYREF), undefined, 'the run is done');
  assert.equal(await live(), 1, 'only the new key is left on the platform');
});
