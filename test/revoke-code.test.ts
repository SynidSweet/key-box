// KBOX-17 (revision 10): every rotation.revoke_unconfirmed row carries `code`, the cause of the pass, from a closed set; the map from publish
// verdicts is exhaustive; an owner-ends row without a master carries the master's code. The box key's retire runs over the real google entry.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { PublishVerdict } from '../src/ports/platform.ts';
import { PUBLISH_STALL_CODE, REVOKE_CODES } from '../src/pure/revoke-codes.ts';
import type { Override } from './fakes/google.ts';
import { lent } from './kit/index.ts';
import { BOX_REF, GRACE, LEAD, WIF, world } from './support/box-key-world.ts';
import type { World } from './support/box-key-world.ts';
import { HOUR, MINUTE, rotationWorld } from './support/rotation-world.ts';
import type { RotationWorld, WorldOptions } from './support/rotation-world.ts';

const rowsOf = (w: RotationWorld) => w.parts.audit.read(0).entries.filter((e) => e.action === 'rotation.revoke_unconfirmed');
const codesOf = (w: RotationWorld): unknown[] => rowsOf(w).map((e) => e.detail['code']);

/** A run through publish, lead and proof: N' taken by Google, in grace with N (as test/box-key-publish.test.ts's own promoted). */
async function promoted(b: World): Promise<void> {
  await b.ownerUploads();
  const run = b.w.orch.start({ keyref: BOX_REF, origin: 'approval' });
  await b.w.orch.idle();
  await b.pass(LEAD);
  await b.pass(MINUTE);
  b.google.takeUpload();
  await b.pass(2 * MINUTE);
  assert.equal(b.w.store.run(run.runId)?.state, 'grace');
}

/** The box key's run after promotion, with the retire stalled the way `stall` says, and the passes that give the retire its tries. */
async function retireStalled(t: TestContext, stall: (b: World) => void, passes = 1): Promise<World> {
  const b = await world(t);
  await promoted(b);
  stall(b);
  await b.pass(GRACE);
  for (let i = 0; i < passes; i += 1) await b.pass(MINUTE);
  return b;
}

test('KBOX-55 KBOX-17 a retire PATCH refused for a missing provider role records revoke_unconfirmed with code publish_refused', async (t) => {
  const b = await retireStalled(t, (x) => x.google.providerRole(false));
  assert.deepEqual(codesOf(b.w), ['publish_refused']);
});

test('KBOX-55 KBOX-17 a retire PATCH answered 503 records revoke_unconfirmed with code publish_unreachable, once for the run', async (t) => {
  const unavailable: Override = { kind: 'status', status: 503, body: '{}' };
  const b = await retireStalled(t, (x) => x.google.override('provider-patch', unavailable), 4);
  assert.deepEqual(codesOf(b.w), ['publish_unreachable']);
});

test('KBOX-55 KBOX-17 a kbox-wif without Token Creator at retire records code publish_refused', async (t) => {
  const b = await retireStalled(t, (x) => x.google.withholdWif(WIF));
  assert.deepEqual(codesOf(b.w), ['publish_refused']);
});

/** Rotates a seeded key to its grace, then lets the step-10 retries run. */
async function stalledAtStepTen(t: TestContext, options: WorldOptions, fault: 'noMaster' | 'masterAmbiguous' | undefined): Promise<RotationWorld> {
  const w = await rotationWorld(t, options);
  const keyref = await w.seedKey();
  w.orch.start({ keyref, origin: 'owner' });
  await w.orch.idle();
  if (fault !== undefined) w.faults[fault] = true;
  w.clock.advance(24 * HOUR);
  await w.orch.idle();
  for (const minutes of [1, 2, 4]) {
    w.clock.advance(minutes * MINUTE);
    await w.orch.idle();
  }
  return w;
}

const alwaysLive: WorldOptions = {
  source: (real) => ({ ...real, platform: (id) => { const kit = real.platform(id); return kit === undefined ? undefined : { ...kit, verifier: { verify: () => Promise.resolve('ok' as const) } }; } }),
};

test('KBOX-51 a step-10 stall of an issuer key records code not_refused; with no master it records the master\'s code', async (t) => {
  const refusing = await stalledAtStepTen(t, alwaysLive, undefined);
  assert.deepEqual(codesOf(refusing), ['not_refused'], 'once for the run');
  const masterless = await stalledAtStepTen(t, {}, 'noMaster');
  const ambiguous = await stalledAtStepTen(t, {}, 'masterAmbiguous');
  assert.deepEqual(codesOf(masterless), ['no_master']);
  assert.deepEqual(codesOf(ambiguous), ['master_ambiguous']);
});

test('KBOX-51 an owner-ends stall records reason owner_ends with code not_refused, and with no master the master\'s code', async (t) => {
  const stalled = async (noMaster: boolean): Promise<RotationWorld> => {
    const w = await rotationWorld(t, { klass: 'admin' });
    const pasted = Buffer.from(`fk-${'ab'.repeat(16)}`);
    await w.platform.set(lent(pasted, 'paste:1'), w.platform.master());
    const key = w.newKey();
    await w.orch.create(key, pasted);
    w.orch.start({ keyref: key.keyref, origin: 'owner' });
    await w.orch.idle();
    w.faults.noMaster = noMaster;
    w.clock.advance(24 * HOUR);
    await w.orch.idle();
    for (const minutes of [1, 2]) {
      w.clock.advance(minutes * MINUTE);
      await w.orch.idle();
    }
    return w;
  };
  const withMaster = await stalled(false);
  assert.ok(rowsOf(withMaster).length >= 3 && rowsOf(withMaster).every((e) => e.detail['reason'] === 'owner_ends' && e.detail['code'] === 'not_refused'));
  const without = await stalled(true);
  assert.ok(rowsOf(without).length >= 3 && rowsOf(without).every((e) => e.detail['reason'] === 'owner_ends' && e.detail['code'] === 'no_master'));
});

test('KBOX-17 every revoke code, and every value of the publish map, is accepted by the revoke_unconfirmed schema; an unknown code is refused', async (t) => {
  const w = await rotationWorld(t);
  const append = (code: unknown): void =>
    w.parts.audit.append({ action: 'rotation.revoke_unconfirmed', subject: 'fake/x/K', at: 1, detail: { run_id: 'run_a', gen: 1, attempt: 1, code } as never });
  const verdicts: readonly Exclude<PublishVerdict, 'ok'>[] = ['refused', 'untrusted', 'unreachable', 'audience_form', 'publish_unconfigured'];
  for (const code of [...REVOKE_CODES, ...verdicts.map((v) => PUBLISH_STALL_CODE[v])]) append(code);
  assert.throws(() => append('made_up'));
  assert.throws(() => w.parts.audit.append({ action: 'rotation.revoke_unconfirmed', subject: 'fake/x/K', at: 1, detail: { run_id: 'run_a', gen: 1, attempt: 1 } }), 'code is required');
  assert.equal(rowsOf(w).length, REVOKE_CODES.length + verdicts.length);
});
