// KBOX-72 (revision 6, unit spare-inactive): the settle job keeps Anthropic spares inactive while they wait in the pool. It is one background job,
// started by the tick and by a submit that held a value, never part of a request; it makes a spare `inactive` at the platform only when P1 to P4
// hold, checks with the verifier that the switch took, and undoes it at once when the box switched the wrong key. Real core (`openRotation`), the real
// file vault, the real Anthropic entry with its verifier and spare control replaced by the in-memory platform of `test/fakes/spare-inactive-platform.ts`
// (a value works while its platform key is active), a TimedClock for every wait, and a fixture `unverified` list per row of the outcome table.
// Port and adapter bullets of KBOX-72's test list (the adapter's mapping of each HTTP answer, the fake passing the same port contract) are in
// `test/spare-control.test.ts`; "the re-ask after activation" is `test/spare-take.test.ts` ("a spare switched on in this step that the verifier
// rejects twice and then accepts is taken"). Values are synthetic (`kbox-test` filler).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createStripeEntry } from '../src/platforms/stripe/index.ts';
import { ApiError } from '../src/pure/errors.ts';
import { ACTIVATION_SETTLE_MS, ACTIVATION_SETTLE_TRIES, spareRef } from '../src/pure/spares.ts';
import { SPARE_NOTICES } from '../src/pure/schemas.ts';
import { createDeletionStore } from '../src/shell/deletion-store.ts';
import { adapterHttpTo, settle, waitUntil } from './kit/index.ts';
import { fakeStripe } from './fakes/stripe-api.ts';
import { ANTHROPIC, HOUR, STRIPE, addBound, addSpare, app, audited, filesOf, finish, notices, openTask, plant, recordState, restricted, seedKey, send, settleByTick, spareOf, spareWorld } from './support/spare-pool-world.ts';
import type { Probes, SpareWorld } from './support/spare-pool-world.ts';

/** KBOX-72: `SETTLE_RETRY_MS`, one hour, written out from the spec so a changed constant is a red test. */
const RETRY_MS = HOUR;

/** The fixtures of KBOX-72's outcome table: which probe ids leave the entry's `unverified` list. */
const ALL_SIX = (p: Probes): readonly string[] => p.holdsInactive;
const BINDS_ONLY = (p: Probes): readonly string[] => p.bindsWith;

/** A world with all six probes proven and one admin key of the Anthropic entry. */
async function armed(t: Parameters<typeof spareWorld>[0], proven: (p: Probes) => readonly string[] = ALL_SIX): Promise<{ s: SpareWorld; keyref: string }> {
  const s = await spareWorld(t, { proven });
  return { s, keyref: seedKey(s.w, { name: 'APP', class: 'admin' }) };
}

const calls = (s: SpareWorld): readonly string[] => s.control.calls.map((c) => `${c.to} ${c.id}`);
const detailsOf = (s: SpareWorld, action: string): readonly Readonly<Record<string, unknown>>[] => audited(s.w, action).map((e) => e.detail);

// --- the outcome table ----------------------------------------------------------------------------------------------------------------

test('KBOX-72 outcome table, all six probes proven: a bound spare goes inactive within one tick, the verifier is asked once the platform answered, and the row says so', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'AAA1');
  const waits = await settleByTick(s);
  assert.deepEqual(calls(s), ['inactive pk_AAA1']);
  assert.equal(s.control.keys.get('pk_AAA1')?.status, 'inactive');
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.platformState, row.platformKeyId], ['held', 'inactive', 'pk_AAA1']);
  assert.equal(waits, 1, 'one wait of ACTIVATION_SETTLE_MS before the first ask');
  assert.deepEqual(detailsOf(s, 'spare.state_set'), [{ seq: spare.seq, to: 'inactive', outcome: 'done', outside: false }]);
});

test('KBOX-72 outcome table, bindsWith proven and any other probe still UNVERIFIED: spares are bound and held live, and the job makes no status call', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  const id = await openTask(s.w, keyref);
  const value = plant(s, 'BBB1');
  const reply = await send(s.w, id, { values: [value] });
  assert.equal(reply.status, 200, reply.body);
  const [row] = s.w.rotation.spares.list(keyref);
  assert.equal(row?.platformKeyId, 'pk_BBB1', 'bound at the paste: the three bindsWith probes are proven');
  await finish(s);
  await settleByTick(s);
  assert.deepEqual(s.control.arrived, [], 'no status call');
  assert.deepEqual([spareOf(s, keyref, 1).status, spareOf(s, keyref, 1).platformState], ['held', 'active']);
  assert.equal(s.control.keys.get('pk_BBB1')?.status, 'active');
});

test('KBOX-72 outcome table, any bindsWith probe still UNVERIFIED (the entry as shipped): no spare is bound, and no status call is made on any spare, not even on a row that names a platform key', async (t) => {
  const { s, keyref } = await armed(t, () => []);
  const id = await openTask(s.w, keyref);
  const reply = await send(s.w, id, { values: [plant(s, 'CCC1')] });
  assert.equal(reply.status, 200, reply.body);
  assert.equal(s.w.rotation.spares.get(keyref, 1)?.platformKeyId, null, 'unbound at the paste');
  assert.equal(s.control.listings, 0, 'no listing was made for it');
  const planted = addBound(s, keyref, 'CCC2');
  await finish(s);
  await settleByTick(s);
  assert.deepEqual(s.control.arrived, []);
  assert.deepEqual([spareOf(s, keyref, planted.seq).status, spareOf(s, keyref, planted.seq).platformState], ['held', 'active']);
});

test('KBOX-72 P1 each one of the six holdsInactive probes still UNVERIFIED alone leaves a bound spare live: no status call', async (t) => {
  const { probes } = await spareWorld(t);
  assert.equal(probes.holdsInactive.length, 6);
  for (const open of probes.holdsInactive) {
    const { s, keyref } = await armed(t, (p) => p.holdsInactive.filter((id) => id !== open));
    const spare = addBound(s, keyref, 'DDD1');
    const before = spareOf(s, keyref, spare.seq);
    await settleByTick(s);
    assert.deepEqual(s.control.arrived, [], open);
    assert.deepEqual(spareOf(s, keyref, spare.seq), before, `${open}: the row is not touched`);
  }
});

test('KBOX-72 outcome table, a probe back to UNVERIFIED after spares were made inactive: no new inactivation, and an already inactive spare is left as it is', async (t) => {
  const { s, keyref } = await armed(t, (p) => p.holdsInactive.filter((id) => id !== 'anthropic.key-reactivate'));
  plant(s, 'EEE1', { status: 'inactive' });
  const off = addSpare(s, keyref, 'EEE1', { platformState: 'inactive' });
  const fresh = addBound(s, keyref, 'EEE2');
  await settleByTick(s);
  assert.deepEqual(s.control.arrived, []);
  assert.deepEqual([spareOf(s, keyref, off.seq).platformState, spareOf(s, keyref, fresh.seq).platformState], ['inactive', 'active']);
});

// --- P2, P3, P4 ----------------------------------------------------------------------------------------------------------------------

test('KBOX-72 P2 a spare that is not held, or whose recorded state is inactive, or that is dead, is never a target', async (t) => {
  const { s, keyref } = await armed(t);
  const claimed = addBound(s, keyref, 'GGG1');
  assert.ok(s.w.rotation.spares.claim(keyref, 'run_x', HOUR) !== undefined);
  assert.equal(spareOf(s, keyref, claimed.seq).status, 'claimed');
  const off = addBound(s, keyref, 'GGG2');
  recordState(s, off, 'inactive');
  const dead = addBound(s, keyref, 'GGG3');
  assert.equal(s.w.rotation.spares.transition(keyref, dead.seq, { status: 'held' }, { status: 'dead', code: 'expired' }), true);
  await settleByTick(s);
  assert.deepEqual(s.control.arrived, []);
});

test('KBOX-72 P2 an unknown spare is tried again only once RETRY_MS has passed since its row last changed: one millisecond short is not enough, exactly that is', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'HHH1');
  recordState(s, spare, 'unknown');
  const changed = spareOf(s, keyref, spare.seq).changedAt;
  s.w.clock.advance(RETRY_MS - 1);
  await settleByTick(s);
  assert.deepEqual(s.control.arrived, [], 'not yet');
  assert.deepEqual([spareOf(s, keyref, spare.seq).platformState, spareOf(s, keyref, spare.seq).changedAt], ['unknown', changed], 'and the row was not touched');
  s.w.clock.advance(1);
  assert.equal(s.w.clock.now() - changed, RETRY_MS);
  await settleByTick(s);
  assert.deepEqual(calls(s), ['inactive pk_HHH1']);
  assert.equal(spareOf(s, keyref, spare.seq).platformState, 'inactive');
});

test('KBOX-72 P3 no master, or two, leaves the spare held, active and untouched: no status call, no row write, and the spare is not left settling', async (t) => {
  for (const mode of ['none', 'ambiguous'] as const) {
    const { s, keyref } = await armed(t);
    const spare = addBound(s, keyref, 'III1');
    const before = spareOf(s, keyref, spare.seq);
    s.master.mode = mode;
    await settleByTick(s);
    assert.deepEqual(s.control.arrived, [], mode);
    assert.deepEqual(spareOf(s, keyref, spare.seq), before, mode);
    s.master.mode = 'one';
    await settleByTick(s);
    assert.deepEqual(calls(s), ['inactive pk_III1'], `${mode}: and with one master the same spare is switched`);
  }
});

test('KBOX-72 P4 an unbound spare (its binding never passed the two-way check, or was undone) is never a target', async (t) => {
  const { s, keyref } = await armed(t);
  plant(s, 'JJJ1');
  const spare = addSpare(s, keyref, 'JJJ1', { bound: false });
  const before = spareOf(s, keyref, spare.seq);
  await settleByTick(s);
  assert.deepEqual(s.control.arrived, []);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
});

test('KBOX-72 P2 a spare whose value file is gone is left as it is: no status call (the sweep of KBOX-73 marks it lost)', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'KKK1');
  s.w.parts.vault.retire(spareRef(keyref), spare.seq);
  assert.deepEqual(filesOf(s.w, keyref), []);
  const before = spareOf(s, keyref, spare.seq);
  await settleByTick(s);
  assert.deepEqual(s.control.arrived, []);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
});

test('KBOX-72 a spare with no verifier that applies is not made inactive: step 3 could not check the switch, so none is made', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'LLL1');
  s.verifier.applies = false;
  const before = spareOf(s, keyref, spare.seq);
  await settleByTick(s);
  assert.deepEqual(s.control.arrived, []);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
});

// --- the transitions, one per answer --------------------------------------------------------------------------------------------------

test('KBOX-72 settle step 2 absent: the spare becomes dead absent, audited, and no verifier is asked', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'MMM1');
  s.control.tell('pk_MMM1', 'absent');
  await settleByTick(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.deadCode], ['dead', 'absent']);
  assert.deepEqual(detailsOf(s, 'spare.state_set'), [{ seq: spare.seq, to: 'inactive', outcome: 'absent', outside: false }]);
  assert.deepEqual(detailsOf(s, 'spare.dead'), [{ seq: spare.seq, code: 'absent' }]);
  assert.deepEqual(s.verifier.seen, []);
});

test('KBOX-72 settle step 2 refused: platform_state goes back to active and the spare returns to held live, with the outcome refused audited', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'NNN1');
  s.control.tell('pk_NNN1', 'refused');
  await settleByTick(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.platformState, row.platformKeyId], ['held', 'active', 'pk_NNN1']);
  assert.deepEqual(detailsOf(s, 'spare.state_set'), [{ seq: spare.seq, to: 'inactive', outcome: 'refused', outside: false }]);
  assert.equal(s.control.keys.get('pk_NNN1')?.status, 'active');
  assert.deepEqual(s.verifier.seen, []);
});

test('KBOX-72 settle step 2 master_refused or unreachable: the spare returns to held with platform_state unknown, and a later job tries again only after RETRY_MS', async (t) => {
  for (const outcome of ['master_refused', 'unreachable'] as const) {
    const { s, keyref } = await armed(t);
    const spare = addBound(s, keyref, 'OOO1');
    s.control.tell('pk_OOO1', outcome);
    await settleByTick(s);
    const row = spareOf(s, keyref, spare.seq);
    assert.deepEqual([row.status, row.platformState, row.platformKeyId], ['held', 'unknown', 'pk_OOO1'], outcome);
    assert.deepEqual(detailsOf(s, 'spare.state_set').map((d) => d['outcome']), [outcome]);
    s.w.clock.advance(RETRY_MS - 1);
    await settleByTick(s);
    assert.equal(s.control.calls.length, 1, `${outcome}: not yet`);
    s.w.clock.advance(1);
    await settleByTick(s);
    assert.equal(s.control.calls.length, 2, `${outcome}: tried again`);
    assert.deepEqual([spareOf(s, keyref, spare.seq).status, spareOf(s, keyref, spare.seq).platformState], ['held', 'inactive'], outcome);
  }
});

test('KBOX-72 settle step 3 the verifier is asked up to three times, ten seconds apart, until it says rejected; the second ask rejecting writes inactive', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'PPP1');
  s.verifier.script.push('ok');
  const before = s.w.clock.now();
  const waits = await settleByTick(s);
  assert.equal(waits, 2);
  assert.equal(s.w.clock.now() - before, 2 * ACTIVATION_SETTLE_MS);
  assert.equal(s.verifier.seen.length, 2);
  assert.deepEqual([spareOf(s, keyref, spare.seq).status, spareOf(s, keyref, spare.seq).platformState], ['held', 'inactive']);
  assert.deepEqual(calls(s), ['inactive pk_PPP1'], 'no undo');
});

// --- a wrong binding ---------------------------------------------------------------------------------------------------------------

/** A spare bound to `pk_wrong` whose value is the key `pk_real`, which a status call on `pk_wrong` never switches: the verifier still accepts. */
function wrongBinding(s: SpareWorld, keyref: string) {
  plant(s, 'QQQ1', { id: 'pk_real' });
  s.control.keys.set('pk_wrong', { id: 'pk_wrong', name: 'in use elsewhere', hint: 'unrelated...hint', status: 'active', expiresAt: null });
  return addSpare(s, keyref, 'QQQ1', { platformKeyId: 'pk_wrong' });
}

test('KBOX-72 settle step 4 a verifier that still accepts after inactivation reactivates the id, unbinds the spare and sends exactly one notice', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = wrongBinding(s, keyref);
  const before = s.w.clock.now();
  const waits = await settleByTick(s);
  assert.equal(waits, ACTIVATION_SETTLE_TRIES);
  assert.equal(s.w.clock.now() - before, 3 * ACTIVATION_SETTLE_MS, 'the key that was set inactive by mistake was off for about 30 s');
  assert.deepEqual(calls(s), ['inactive pk_wrong', 'active pk_wrong']);
  assert.equal(s.control.keys.get('pk_wrong')?.status, 'active');
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.platformKeyId, row.platformState, row.expiresAt], ['held', null, 'active', null]);
  assert.deepEqual(detailsOf(s, 'spare.state_set').map((d) => [d['to'], d['outcome']]), [['inactive', 'done'], ['active', 'done']]);
  assert.deepEqual(detailsOf(s, 'spare.unbound'), [{ seq: spare.seq }]);
  assert.equal(notices(s.w, 'spare_bind_undone'), 1);
  assert.deepEqual(
    s.w.parts.events.after(0).filter((e) => e.kind === 'box.notice' && e.data['code'] === 'spare_bind_undone').map((e) => e.data['text']),
    [SPARE_NOTICES.spare_bind_undone],
  );
  await settleByTick(s);
  assert.equal(s.control.calls.length, 2, 'unbound, it is a live spare and never a target again');
});

test('KBOX-72 settle step 4 a reactivation that the platform does not answer still unbinds the spare and records the state as unknown, never as active', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = wrongBinding(s, keyref);
  s.control.tell('pk_wrong', 'done', 'unreachable');
  await settleByTick(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.platformKeyId, row.platformState], ['held', null, 'unknown']);
  assert.deepEqual(detailsOf(s, 'spare.state_set').map((d) => [d['to'], d['outcome']]), [['inactive', 'done'], ['active', 'unreachable']]);
  assert.equal(notices(s.w, 'spare_bind_undone'), 1);
});

test('KBOX-72 settle step 3 a verifier that never answers does not leave the spare off: it is reactivated, kept bound and held, with no notice', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'RRR1');
  s.verifier.script.push('unreachable', 'unreachable', 'unreachable');
  await settleByTick(s);
  assert.deepEqual(calls(s), ['inactive pk_RRR1', 'active pk_RRR1']);
  assert.equal(s.control.keys.get('pk_RRR1')?.status, 'active');
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.platformKeyId, row.platformState], ['held', 'pk_RRR1', 'active']);
  assert.equal(notices(s.w, 'spare_bind_undone'), 0);
  assert.deepEqual(detailsOf(s, 'spare.unbound'), []);
});

// --- the deletion's open, and the take, while a spare is settling ---------------------------------------------------------------------

function openDeletion(s: SpareWorld, keyref: string): void {
  createDeletionStore(s.w.parts.db, s.w.clock, s.w.parts.hub).open({ approvalId: 'apr_del', keyref, platform: ANTHROPIC, runId: 'run_del', gen: 1, intentName: 'intent-del' });
}

/** Starts the job with a status call that never answers, and waits until the call has arrived. */
async function heldAtPlatform(s: SpareWorld): Promise<void> {
  s.control.hold();
  s.w.rotation.tick();
  s.w.clock.advance(0);
  await waitUntil(() => s.control.arrived.length > 0, 'the status call to arrive');
}

test('KBOX-72 KBOX-68 a deletion opened while a spare is settling leaves it dead key_deleting, and the job that finds it so changes no row', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'SSS1');
  await heldAtPlatform(s);
  assert.equal(spareOf(s, keyref, spare.seq).status, 'settling');
  openDeletion(s, keyref);
  const dead = spareOf(s, keyref, spare.seq);
  assert.deepEqual([dead.status, dead.deadCode], ['dead', 'key_deleting']);
  s.control.release();
  await finish(s);
  const after = spareOf(s, keyref, spare.seq);
  assert.deepEqual([after.status, after.deadCode, after.platformState], ['dead', 'key_deleting', 'unknown'], 'the job wrote neither inactive nor held');
  assert.equal(after.changedAt, dead.changedAt);
  assert.equal(s.control.keys.get('pk_SSS1')?.status, 'inactive', 'the platform change the box made stands: the deletion ends the spare anyway');
});

test('KBOX-72 a deletion opened while a spare is settling, with a verifier that still accepts after inactivation: the id is set active again and the dead row loses its platform key id', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = wrongBinding(s, keyref);
  await heldAtPlatform(s);
  openDeletion(s, keyref);
  s.control.release();
  await finish(s);
  assert.deepEqual(calls(s), ['inactive pk_wrong', 'active pk_wrong']);
  assert.equal(s.control.keys.get('pk_wrong')?.status, 'active');
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.deadCode, row.platformKeyId], ['dead', 'key_deleting', null], 'the ender then takes the owner path for this spare');
  assert.equal(notices(s.w, 'spare_bind_undone'), 1);
});

test('KBOX-72 KBOX-71 a take started while a spare is settling takes another spare and never the settling one', async (t) => {
  const { s, keyref } = await armed(t);
  const settling = addBound(s, keyref, 'TTT1');
  const other = addBound(s, keyref, 'TTT2');
  await heldAtPlatform(s);
  assert.equal(spareOf(s, keyref, settling.seq).status, 'settling');
  s.w.rotation.orchestrator.start({ keyref, origin: 'spare' });
  await waitUntil(() => audited(s.w, 'spare.taken').length > 0, 'the take');
  assert.deepEqual(detailsOf(s, 'spare.taken').map((d) => d['seq']), [other.seq]);
  const row = spareOf(s, keyref, settling.seq);
  assert.deepEqual([row.status, row.runId], ['settling', null]);
  s.control.release();
  await finish(s);
});

test('KBOX-72 KBOX-71 a key whose only spare is settling has no usable spare: a run of origin spare is refused pool_empty and no claim can take it', async (t) => {
  const { s, keyref } = await armed(t);
  const settling = addBound(s, keyref, 'UUU1');
  await heldAtPlatform(s);
  assert.throws(
    () => s.w.rotation.orchestrator.start({ keyref, origin: 'spare' }),
    (error: unknown) => error instanceof ApiError && error.code === 'rejected' && error.detail !== undefined && 'code' in error.detail && error.detail.code === 'pool_empty',
  );
  assert.equal(s.w.rotation.spares.claim(keyref, 'run_x', HOUR), undefined, 'the take step would find none: pool_exhausted');
  assert.equal(spareOf(s, keyref, settling.seq).status, 'settling');
  s.control.release();
  await finish(s);
});

// --- one job, never in front of anything -----------------------------------------------------------------------------------------------

test('KBOX-72 the job is not doubled when a status call never answers: later ticks join it, and the tick itself returns at once', async (t) => {
  const { s, keyref } = await armed(t);
  const first = addBound(s, keyref, 'VVV1');
  const second = addBound(s, keyref, 'VVV2');
  await heldAtPlatform(s);
  for (let i = 0; i < 3; i += 1) {
    s.w.rotation.tick();
    s.w.clock.advance(0);
    await settle();
  }
  assert.deepEqual(s.control.arrived, [{ id: 'pk_VVV1', to: 'inactive' }], 'one status call: no second job went for the other spare');
  assert.equal(spareOf(s, keyref, first.seq).status, 'settling');
  assert.deepEqual([spareOf(s, keyref, second.seq).status, spareOf(s, keyref, second.seq).platformState], ['held', 'active']);
  s.control.release();
  await finish(s);
  assert.deepEqual(calls(s), ['inactive pk_VVV1', 'inactive pk_VVV2'], 'the one job went on to the next spare');
});

test('KBOX-72 a failure of the box\'s own master store inside the job is audited and returns the spare to held unknown, never settling, and the next spare is still tried', async (t) => {
  const { s, keyref } = await armed(t);
  const a = addBound(s, keyref, 'WWW1');
  const b = addBound(s, keyref, 'WWW2');
  s.master.mode = 'unreadable';
  await settleByTick(s);
  assert.equal(s.control.keys.get('pk_WWW1')?.status, 'active', 'no change reached the platform');
  assert.equal(s.control.keys.get('pk_WWW2')?.status, 'active');
  for (const spare of [a, b]) assert.deepEqual([spareOf(s, keyref, spare.seq).status, spareOf(s, keyref, spare.seq).platformState], ['held', 'unknown']);
  assert.deepEqual(
    detailsOf(s, 'rotation.drive_failed').filter((d) => d['run_id'] === 'settle').map((d) => d['code']),
    ['settle_failed', 'settle_failed'],
  );
  assert.equal(audited(s.w, 'spare.state_set').length, 0);
  s.master.mode = 'one';
  s.w.clock.advance(RETRY_MS);
  await settleByTick(s);
  assert.deepEqual(detailsOf(s, 'spare.state_set').map((d) => [d['seq'], d['outcome']]), [[a.seq, 'done'], [b.seq, 'done']]);
  assert.deepEqual([a, b].map((x) => spareOf(s, keyref, x.seq).platformState), ['inactive', 'inactive']);
});

// --- the paste ---------------------------------------------------------------------------------------------------------------------

test('KBOX-72 KBOX-69 the paste request makes no status call: the spare it held is made inactive by the job it started, after the answer', async (t) => {
  const { s, keyref } = await armed(t);
  const id = await openTask(s.w, keyref);
  const value = plant(s, 'XXX1');
  const reply = await send(s.w, id, { values: [value] });
  assert.equal(reply.status, 200, reply.body);
  assert.equal(s.w.rotation.spares.get(keyref, 1)?.platformKeyId, 'pk_XXX1');
  assert.deepEqual(s.control.arrived, [], 'the request made no status call');
  assert.equal(s.control.keys.get('pk_XXX1')?.status, 'active');
  await finish(s);
  assert.deepEqual(calls(s), ['inactive pk_XXX1']);
  assert.deepEqual([spareOf(s, keyref, 1).status, spareOf(s, keyref, 1).platformState], ['held', 'inactive']);
});

test('KBOX-72 only a submit that held a value starts the job: a refused value and a finished submit start none', async (t) => {
  const { s, keyref } = await armed(t);
  const id = await openTask(s.w, keyref);
  const base = s.w.clock.pendingTimers;
  const refused = await send(s.w, id, { values: ['sk-ant-short'] });
  assert.equal(refused.status, 422, refused.body);
  assert.equal(s.w.clock.pendingTimers, base, 'a submit that held nothing asked for no job');
  const done = await send(s.w, id, { finished: true });
  assert.equal(done.status, 200, done.body);
  assert.equal(s.w.clock.pendingTimers, base, 'and neither did finished');
  const held = await openTask(s.w, keyref);
  const standing = s.w.clock.pendingTimers;
  const kept = await send(s.w, held, { values: [plant(s, 'YYY1')] });
  assert.equal(kept.status, 200, kept.body);
  assert.equal(s.w.clock.pendingTimers, standing + 1, 'a submit that held a value asked for the job');
  await finish(s);
});

// --- Stripe ------------------------------------------------------------------------------------------------------------------------

test('KBOX-72 Stripe declares no spares, and a Stripe spare is never the target of a status call, even beside an Anthropic spare that is', async (t) => {
  const stripe = createStripeEntry({ http: adapterHttpTo(await fakeStripe(t)) });
  assert.equal(stripe.spares, undefined);
  const { s, keyref } = await armed(t);
  const live = seedKey(s.w, { name: 'LIVE', platform: STRIPE, class: 'admin' });
  // A row that names a platform key, which no Stripe spare ever does: only the entry having no spare control stands between it and a status call.
  const spare = s.w.rotation.spares.insert({ keyref: live, value: Buffer.from(restricted('SPR1')), pasteId: 'apr_spares', platformKeyId: 'pk_stripe' });
  const anthropic = addBound(s, keyref, 'ZZZ1');
  const before = spareOf(s, live, spare.seq);
  await settleByTick(s);
  assert.deepEqual(calls(s), ['inactive pk_ZZZ1'], 'the job ran, for the Anthropic spare only');
  assert.equal(spareOf(s, keyref, anthropic.seq).platformState, 'inactive');
  assert.deepEqual(spareOf(s, live, spare.seq), before, 'the Stripe spare is untouched');
});

// --- no value anywhere ---------------------------------------------------------------------------------------------------------------

test('KBOX-72 no audit row, event or journal line holds a spare value or the master, through a settle, an undo and a failure', async (t) => {
  const { s, keyref } = await armed(t);
  const wrong = wrongBinding(s, keyref);
  addBound(s, keyref, 'AAB1');
  s.control.tell('pk_AAB1', 'unreachable');
  await settleByTick(s);
  assert.equal(spareOf(s, keyref, wrong.seq).platformKeyId, null);
  const everything = JSON.stringify([s.w.parts.audit.read(0).entries, s.w.parts.events.after(0), s.w.journal]);
  for (const secret of [app('QQQ1'), app('AAB1'), Buffer.from(s.w.platform.masterBytes).toString('utf8')]) assert.equal(everything.includes(secret), false);
  assert.ok(audited(s.w, 'spare.unbound').length > 0, 'the run did write the rows this test looks through');
});
