// KBOX-71 (revision 6, unit spare-take): a rotation of an admin key on a paste-source platform takes the key's next usable spare instead of
// asking for a paste. Two worlds: `rotationWorld` with its optional `SpareTaker` (the orchestrator alone, its crash points and reconcile), on the
// fake platform stripped of its issuer so its keys are paste-source; and `routesWorld` (the production `openRotation` wiring: the tick, the
// executor, the routes and the paste flow) on its paste-only platform. Values are synthetic (`sp-`/`pk-` and hex filler).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { Retirer, Verifier } from '../src/ports/issuer.ts';
import type { KeyShape } from '../src/ports/types.ts';
import { VaultError } from '../src/pure/errors.ts';
import { spareRef } from '../src/pure/spares.ts';
import type { PlatformKit, PlatformSource, Point } from '../src/shell/rotation-ports.ts';
import { createSpareStore } from '../src/shell/spare-store.ts';
import type { NewSpare, SpareStore } from '../src/shell/spare-store.ts';
import { FakeSpareControl } from './fakes/anthropic-keys-admin.ts';
import { RecordingRetirer, TakeVerifier } from './fakes/spare-take-platform.ts';
import { bytesOf, waitUntil } from './kit/index.ts';
import { HOUR, rotationWorld } from './support/rotation-world.ts';
import type { RotationWorld } from './support/rotation-world.ts';
import { PASTE_PLATFORM, pasteValue, routesWorld } from './support/routes-world.ts';
import type { PasteView, RoutesWorld } from './support/routes-world.ts';

const DAY = 24 * HOUR;

// --- the orchestrator's world -----------------------------------------------------------------------------------------------------

const KEY = 'fake/shop/ADMIN_KEY';
const SHAPE: KeyShape = { prefix: 'sp-', alphabet: 'hex', coreLength: { min: 32, max: 32 }, random: true };
const CURRENT = `sp-${'c'.repeat(32)}`;
const spareValue = (n: number): string => `sp-${n.toString(16).padStart(32, '0')}`;

interface Pool {
  readonly w: RotationWorld;
  readonly spares: SpareStore;
  readonly verifier: TakeVerifier;
  readonly control: FakeSpareControl;
  readonly retirer: RecordingRetirer;
}

/** The fake platform's kit as a paste-only entry's: no issuer, its own shape and class, the test's verifier, spare control and (unless false) a retirer. */
function pasteOnly(kit: PlatformKit, verifier: Verifier, control: FakeSpareControl | undefined, retirer: Retirer | undefined): PlatformKit {
  const { issuer, verifier: issuerVerifier, ...rest } = kit;
  void issuer;
  void issuerVerifier;
  return { ...rest, shape: SHAPE, classify: () => 'admin', verifier, ...(control === undefined ? {} : { spares: control }), ...(retirer === undefined ? {} : { retirer }) };
}

async function pool(t: TestContext, o: { readonly retirer?: false; readonly control?: false } = {}): Promise<Pool> {
  const verifier = new TakeVerifier();
  const control = new FakeSpareControl({ bindsWith: [], holdsInactive: [] });
  const retirer = new RecordingRetirer();
  const w = await rotationWorld(t, {
    klass: 'admin',
    spares: true,
    source: (real: PlatformSource): PlatformSource => ({
      ...real,
      platform: (id) => {
        const kit = real.platform(id);
        return kit === undefined ? undefined : pasteOnly(kit, verifier.verifier, o.control === false ? undefined : control, o.retirer === false ? undefined : retirer.retirer);
      },
    }),
  });
  control.masters.add(Buffer.from(w.platform.masterBytes).toString('utf8'));
  const spares = createSpareStore(w.parts.db, w.clock, w.parts.vault);
  // The admin key, put straight into the stores: generation 1 current, two runtime destinations, one hour of grace.
  w.parts.meta.putKey({ keyref: KEY, platform: 'fake', name: 'ADMIN_KEY', projects: ['shop'], class: 'admin', status: 'works', gen_current: 1, schedule: { rotate_every_days: 90, grace_hours: 1, next_due_at: null, expires_at: null }, coverage: null, last_use_at: null });
  for (const target of ['app-a', 'app-b']) w.parts.meta.putDestination(KEY, { kind: 'vercel_env', target, readable_by: 'runtime' });
  w.store.putKeyInfo(KEY, { scopeItems: ['admin'], location: { region: 'eu' }, rotatedAt: w.clock.now(), markAdmin: true });
  w.parts.vault.put(KEY, 1, Buffer.from(CURRENT));
  w.store.putGen({ keyref: KEY, gen: 1, status: 'current', platformKeyId: null, location: { region: 'eu' } });
  return { w, spares, verifier, control, retirer };
}

/** A spare of the key holding `spareValue(n)` (or `value`); the verifier accepts it unless `accepted` is false. */
function addSpare(p: Pool, n: number, o: Omit<Partial<NewSpare>, 'value' | 'keyref'> & { readonly value?: string; readonly accepted?: false } = {}): number {
  const value = o.value ?? spareValue(n);
  if (o.accepted !== false) p.verifier.accepted.add(value);
  const { accepted, value: given, ...extra } = o;
  void accepted;
  void given;
  return p.spares.insert({ keyref: KEY, value: Buffer.from(value), pasteId: 'apr_spares', ...extra }).seq;
}

/** A bound spare the platform holds switched off: its id is `pk_<n>`. */
function addInactive(p: Pool, n: number): number {
  const id = `pk_${n}`;
  p.control.keys.set(id, { id, name: `spare ${n}`, hint: `sp-...${n}`, status: 'inactive', expiresAt: null });
  return addSpare(p, n, { platformKeyId: id, platformState: 'inactive' });
}

const spareOf = (p: Pool, seq: number) => p.spares.get(KEY, seq);
const filesOf = (p: Pool, ref: string): readonly number[] => p.w.parts.vault.generations(ref);
const runOf = (p: Pool) => p.w.store.runs().filter((r) => r.keyref === KEY);
const valueOf = async (p: Pool, gen: number): Promise<string> => Buffer.from(await bytesOf(p.w.parts.vault.lend(KEY, gen))).toString('utf8');
const notices = (w: RotationWorld, code: string): number => w.events('box.notice').filter((e) => e.data['code'] === code).length;
const failures = (w: RotationWorld): readonly string[] => w.events('rotation.failed').map((e) => String(e.data['reason_code']));
const audited = (w: RotationWorld, action: string) => w.parts.audit.read(0).entries.filter((e) => e.action === action);

/** Starts a spare run and lets it work until it waits. */
async function takeOne(p: Pool): Promise<string> {
  const run = p.w.orch.start({ keyref: KEY, origin: 'spare' });
  await p.w.orch.idle();
  return run.runId;
}

// --- choosing and taking --------------------------------------------------------------------------------------------------------

test('KBOX-71 (b) the spare taken is the one expiring first, none last, then by seq: catches a take that ignores expiry or seq', async (t) => {
  const p = await pool(t);
  const now = p.w.clock.now();
  addSpare(p, 1);
  addSpare(p, 2, { expiresAt: now + 100 * DAY });
  const third = addSpare(p, 3, { expiresAt: now + 50 * DAY });
  await takeOne(p);
  assert.equal(spareOf(p, third)?.status, 'taken');
  assert.equal(spareOf(p, third)?.takenGen, 2);
  assert.equal(await valueOf(p, 2), spareValue(3));
  assert.deepEqual([spareOf(p, 1)?.status, spareOf(p, 2)?.status], ['held', 'held']);
});

test('KBOX-71 a spare expiring inside the key grace plus 2 days is skipped, one just past it is taken: catches the usable boundary', async (t) => {
  const p = await pool(t);
  const now = p.w.clock.now();
  const edge = now + HOUR + 2 * DAY;
  const inside = addSpare(p, 1, { expiresAt: edge });
  const past = addSpare(p, 2, { expiresAt: edge + 1 });
  await takeOne(p);
  assert.equal(spareOf(p, inside)?.status, 'held');
  assert.equal(spareOf(p, past)?.status, 'taken');
});

test('KBOX-71 (e) a spare the verifier rejects is dead, the next one is taken, with exactly one spare_dead notice', async (t) => {
  const p = await pool(t);
  const bad = addSpare(p, 1, { accepted: false });
  const good = addSpare(p, 2);
  p.w.orch.start({ keyref: KEY, origin: 'spare' });
  await waitUntil(() => p.w.clock.pendingTimers > 0 || spareOf(p, good)?.status === 'taken', 'the take to end or to wait for a re-ask');
  assert.equal(spareOf(p, good)?.status, 'taken', 'a spare not switched on in this step is asked once: no re-ask wait holds the take');
  await p.w.orch.idle();
  assert.equal(p.verifier.seen.filter((v) => v === spareValue(1)).length, 1, 'the rejected spare was asked once');
  await p.w.settle();
  assert.deepEqual([spareOf(p, bad)?.status, spareOf(p, bad)?.deadCode], ['dead', 'verifier_rejected']);
  assert.equal(spareOf(p, good)?.status, 'taken');
  assert.equal(notices(p.w, 'spare_dead'), 1);
  assert.equal(p.w.store.gen(KEY, 2)?.status, 'current');
  assert.equal(await valueOf(p, 2), spareValue(2));
});

test('KBOX-71 (d) a spare whose value is the current generation is dead duplicate and the next one is taken', async (t) => {
  const p = await pool(t);
  const same = addSpare(p, 1, { value: CURRENT });
  const next = addSpare(p, 2);
  await takeOne(p);
  assert.deepEqual([spareOf(p, same)?.status, spareOf(p, same)?.deadCode], ['dead', 'duplicate']);
  assert.equal(spareOf(p, next)?.status, 'taken');
});

test('KBOX-71 three spares that each die at verify: two die, the run fails spares_failing and the third stays held', async (t) => {
  const p = await pool(t);
  const seqs = [addSpare(p, 1, { accepted: false }), addSpare(p, 2, { accepted: false }), addSpare(p, 3, { accepted: false })];
  await takeOne(p);
  assert.deepEqual(seqs.map((s) => spareOf(p, s)?.status), ['dead', 'dead', 'held']);
  assert.equal(runOf(p)[0]?.state, 'failed');
  assert.equal(runOf(p)[0]?.reasonCode, 'spares_failing');
  assert.deepEqual(failures(p.w), ['spares_failing'], 'one failure notice');
  assert.equal(notices(p.w, 'spare_dead'), 1, 'one spare_dead notice for the run');
  assert.equal(p.w.store.gen(KEY, 2), undefined);
});

test('KBOX-71 (e) the verifier unreachable fails the run verifier_unreachable at issuing and the spare is held again with its file', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.verifier.unreachable.add(spareValue(1));
  await takeOne(p);
  assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.failedStep, runOf(p)[0]?.reasonCode], ['failed', 'issuing', 'verifier_unreachable']);
  assert.equal(spareOf(p, seq)?.status, 'held');
  assert.equal(spareOf(p, seq)?.runId, null);
  assert.deepEqual(filesOf(p, spareRef(KEY)), [seq]);
  assert.deepEqual(filesOf(p, KEY), [1]);
});

// --- activation ---------------------------------------------------------------------------------------------------------------

test('KBOX-71 (c) activation done: the spare is switched on, recorded active and taken, with its state_set audit', async (t) => {
  const p = await pool(t);
  const seq = addInactive(p, 1);
  await takeOne(p);
  assert.deepEqual(p.control.calls, [{ id: 'pk_1', to: 'active' }]);
  assert.equal(spareOf(p, seq)?.status, 'taken');
  assert.equal(spareOf(p, seq)?.platformState, 'active');
  assert.deepEqual(audited(p.w, 'spare.state_set').map((e) => e.detail['outcome']), ['done']);
});

test('KBOX-71 (c) activation absent or refused kills that spare with the answer as its code, and the next spare is taken', async (t) => {
  for (const answer of ['absent', 'refused'] as const) {
    const p = await pool(t);
    const first = addInactive(p, 1);
    p.control.tell('pk_1', answer);
    const second = addSpare(p, 2);
    await takeOne(p);
    assert.deepEqual([spareOf(p, first)?.status, spareOf(p, first)?.deadCode], ['dead', answer], answer);
    assert.equal(spareOf(p, second)?.status, 'taken', answer);
  }
});

test('KBOX-71 (c) activation master_refused or unreachable fails the run with its code and the spare is held unknown, never killed', async (t) => {
  for (const [answer, code] of [['master_refused', 'master_refused'], ['unreachable', 'spare_unreachable']] as const) {
    const p = await pool(t);
    const seq = addInactive(p, 1);
    p.control.tell('pk_1', answer);
    await takeOne(p);
    assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.reasonCode], ['failed', code], answer);
    assert.deepEqual([spareOf(p, seq)?.status, spareOf(p, seq)?.platformState], ['held', 'unknown'], answer);
  }
});

test('KBOX-71 (c) ten bound inactive spares and a master the platform answers 401: the run fails master_refused and all ten stay held', async (t) => {
  const p = await pool(t);
  p.control.masters.clear();
  const seqs = Array.from({ length: 10 }, (_, i) => addInactive(p, i + 1));
  await takeOne(p);
  assert.equal(runOf(p)[0]?.reasonCode, 'master_refused');
  assert.deepEqual(seqs.map((s) => spareOf(p, s)?.status), Array(10).fill('held'));
  assert.equal(p.control.calls.length, 1, 'one call: no spare is tried after a fault of the master');
});

test('KBOX-71 (e) a spare switched on in this step that the verifier rejects twice and then accepts is taken (the re-ask after activation)', async (t) => {
  const p = await pool(t);
  const seq = addInactive(p, 1);
  p.verifier.script.push('rejected', 'rejected');
  p.w.orch.start({ keyref: KEY, origin: 'spare' });
  for (let i = 0; i < 2; i += 1) {
    await waitUntil(() => p.w.clock.pendingTimers > 0, 'the re-ask wait');
    p.w.clock.advance(10_000);
  }
  await p.w.orch.idle();
  assert.equal(spareOf(p, seq)?.status, 'taken');
  assert.ok(p.verifier.seen.filter((v) => v === spareValue(1)).length >= 3, 'asked three times at (e)');
});

// --- the store --------------------------------------------------------------------------------------------------------------

test('KBOX-71 (f) revision 8: the take stores generation N+1 pending with a null platform key id and writes exactly one key.changed', async (t) => {
  const p = await pool(t);
  addSpare(p, 1, { platformKeyId: 'pk_1' });
  const marks: Partial<Record<Point, number>> = {};
  p.w.checkpoints.hook = (point) => {
    if (point === 'spare_put' || point === 'stored') marks[point] = p.w.parts.events.head();
    return Promise.resolve();
  };
  await takeOne(p);
  const from = marks.spare_put;
  const to = marks.stored;
  assert.ok(from !== undefined && to !== undefined, 'both points were reached');
  const changed = p.w.parts.events.after(from).filter((e) => e.seq <= to && e.kind === 'key.changed');
  assert.equal(changed.length, 1);
  assert.equal(p.w.store.gen(KEY, 2)?.platformKeyId, null, 'a generation with an id would be read as box-made');
  assert.deepEqual(audited(p.w, 'spare.taken').map((e) => [e.detail['seq'], e.detail['gen']]), [[1, 2]]);
});

test('KBOX-71 a spare moved out of claimed under a running take fails the run spare_moved with no generation row and no file at gen_new', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.w.checkpoints.hook = (point) => {
    const run = p.w.store.activeRunOf(KEY);
    if (point === 'spare_claimed' && run !== undefined) p.spares.transition(KEY, seq, { status: 'claimed', runId: run.runId }, { status: 'dead', code: 'lost' });
    return Promise.resolve();
  };
  await takeOne(p);
  assert.equal(runOf(p)[0]?.reasonCode, 'spare_moved');
  assert.equal(p.w.store.gen(KEY, 2), undefined);
  assert.deepEqual(filesOf(p, KEY), [1]);
});

test('KBOX-71 a run that fails at issuing after spare_put leaves no file at gen_new and gives its still claimed spare back held with its file: catches a giveBack that drops the release', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.w.checkpoints.hook = (point) => {
    if (point !== 'spare_put') return Promise.resolve();
    assert.deepEqual(filesOf(p, KEY), [1, 2], 'the value was put at gen_new before the transaction');
    assert.equal(spareOf(p, seq)?.status, 'claimed', 'the hook leaves the spare claimed: only the give-back can release it');
    // The store refuses the generation row (a disk fault at the transaction): the step fails with the spare still claimed.
    p.w.parts.db.exec("CREATE TRIGGER no_gen BEFORE INSERT ON rotation_gens BEGIN SELECT RAISE(ABORT, 'disk full'); END");
    return Promise.resolve();
  };
  await takeOne(p);
  await p.w.settle();
  assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.failedStep], ['failed', 'issuing']);
  assert.equal(p.w.store.gen(KEY, 2), undefined);
  assert.deepEqual(filesOf(p, KEY), [1]);
  assert.deepEqual([spareOf(p, seq)?.status, spareOf(p, seq)?.runId], ['held', null]);
  assert.deepEqual(filesOf(p, spareRef(KEY)), [seq]);
});

// --- crash recovery -----------------------------------------------------------------------------------------------------------

test('KBOX-71 a crash at each take point: a new core resume then reconcile finish the same run with one claim, one generation and one file', async (t) => {
  for (const at of ['spare_claimed', 'spare_activating', 'spare_activated', 'spare_put', 'stored'] as const) {
    const p = await pool(t);
    const seq = addInactive(p, 1);
    addSpare(p, 2);
    p.w.checkpoints.arm(at);
    const runId = await takeOne(p);
    assert.ok(p.w.checkpoints.seen.includes(at), `${at} was reached`);
    const failedAtCrash = audited(p.w, 'rotation.drive_failed').length;
    p.w.build();
    await p.w.orch.resume();
    await assert.doesNotReject(p.w.reconciler.run(), at);
    await p.w.settle();
    const runs = runOf(p);
    assert.deepEqual(runs.map((r) => [r.runId, r.origin, r.state]), [[runId, 'spare', 'done']], `${at}: the same run, never one of origin reconcile`);
    assert.deepEqual(p.spares.list(KEY).map((s) => [s.seq, s.status, s.runId]), [[seq, 'taken', runId], [2, 'held', null]], `${at}: one claim`);
    assert.deepEqual(p.w.store.gens(KEY).map((g) => g.gen), [1, 2], `${at}: one generation`);
    assert.deepEqual(filesOf(p, KEY), [1, 2], `${at}: one file at gen_new`);
    assert.equal(await valueOf(p, 2), spareValue(1), at);
    assert.equal(audited(p.w, 'rotation.restarted').length, 0, at);
    assert.equal(audited(p.w, 'rotation.drive_failed').length, failedAtCrash, `${at}: no drive_failed, whatever its code, after the crash`);
    assert.equal(p.w.store.key(KEY)?.status, 'works', at);
  }
});

test('KBOX-71 reconcile lets an unleased spare run at issuing go again without a listing, and retake launches it under its own run id', async (t) => {
  const p = await pool(t);
  addSpare(p, 1);
  p.w.checkpoints.arm('spare_claimed');
  const runId = await takeOne(p);
  p.w.build();
  const listed = p.w.seenAt.listAt.length;
  await p.w.reconciler.run();
  assert.equal(p.w.seenAt.listAt.length, listed, 'mayGoAgain made no listing call');
  await p.w.orch.idle();
  assert.deepEqual(runOf(p).map((r) => r.runId), [runId]);
  assert.equal(runOf(p)[0]?.state, 'grace', 'the same run went on past issuing');

  const q = await pool(t);
  addSpare(q, 1);
  q.w.checkpoints.arm('spare_claimed');
  const other = await takeOne(q);
  q.w.build();
  assert.equal(q.w.orch.retake(other).runId, other);
  await q.w.orch.idle();
  assert.deepEqual(runOf(q).map((r) => [r.runId, r.origin]), [[other, 'spare']]);
  assert.equal(audited(q.w, 'rotation.restarted').length, 0);
});

test('KBOX-71 negative control: an issuing run of origin approval with nothing stored is still skipped by resume and restarted by retake', async (t) => {
  const w = await rotationWorld(t);
  const keyref = await w.seedKey();
  w.checkpoints.arm('issued');
  const old = w.orch.start({ keyref, origin: 'approval' });
  await w.orch.idle();
  w.build();
  const issued = w.trace.filter((s) => s === 'issue').length;
  await w.orch.resume();
  assert.equal(w.store.run(old.runId)?.state, 'issuing');
  assert.equal(w.trace.filter((s) => s === 'issue').length, issued, 'resume launched nothing');
  const next = w.orch.retake(old.runId);
  assert.notEqual(next.runId, old.runId);
  assert.equal(next.origin, 'reconcile');
  assert.equal(w.store.run(old.runId)?.state, 'abandoned');
  await w.orch.idle();
});

// --- the rollback before any push ----------------------------------------------------------------------------------------------

test('KBOX-71 KBOX-17 a spare run failing at step 5 makes gen_new failed, deletes its file and returns the spare, asking no master', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.verifier.script.push('ok', 'unreachable');
  await takeOne(p);
  assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.failedStep], ['failed', 'verifying']);
  assert.equal(p.w.store.gen(KEY, 2)?.status, 'failed');
  assert.deepEqual(filesOf(p, KEY), [1]);
  assert.equal(spareOf(p, seq)?.status, 'held');
  assert.deepEqual(filesOf(p, spareRef(KEY)), [seq]);
  assert.equal(p.w.masterAsked.length, 0);
});

test('KBOX-71 a crash after failSpareGen is finished by the resumed rollback', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.verifier.script.push('ok', 'unreachable');
  p.w.checkpoints.arm('spare_returned');
  await takeOne(p);
  assert.ok(p.w.checkpoints.seen.includes('spare_returned'));
  assert.equal(p.w.store.gen(KEY, 2)?.status, 'failed');
  p.w.build();
  await p.w.orch.resume();
  assert.equal(runOf(p)[0]?.state, 'failed');
  assert.deepEqual(filesOf(p, KEY), [1]);
  assert.equal(spareOf(p, seq)?.status, 'held');
});

test('KBOX-71 a spare run failing at step 6 after one push intent keeps the spare taken and gen_new grace (today rollback)', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.w.destinations.a.refuse('app-b');
  await takeOne(p);
  assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.failedStep], ['failed', 'pushing']);
  assert.equal(p.w.store.gen(KEY, 2)?.status, 'grace');
  assert.equal(spareOf(p, seq)?.status, 'taken');
});

// --- step 10 and the values pushed -------------------------------------------------------------------------------------------------

test('KBOX-71 the taken generation has a null platform key id, so step 10 ends the old key with the retirer (as Anthropic)', async (t) => {
  const p = await pool(t);
  addSpare(p, 1);
  await takeOne(p);
  await p.w.settle();
  assert.equal(runOf(p)[0]?.state, 'done');
  assert.equal(p.w.store.gen(KEY, 2)?.platformKeyId, null);
  assert.deepEqual(p.retirer.retired, [CURRENT]);
});

test('KBOX-71 without a retirer step 10 is owner_ends (as Stripe): the owner is sent the words while the old key works', async (t) => {
  const p = await pool(t, { retirer: false });
  addSpare(p, 1);
  p.verifier.accepted.add(CURRENT);
  await takeOne(p);
  await p.w.settle();
  assert.equal(runOf(p)[0]?.state, 'revoking');
  assert.equal(p.w.push.sent.filter((m) => m.kind === 'rotation_owner_ends').length, 1);
  assert.equal(audited(p.w, 'rotation.revoke_unconfirmed')[0]?.detail['reason'], 'owner_ends');
});

test('KBOX-71 a second held spare value is in no push body during a pool rotation of its key', async (t) => {
  const p = await pool(t);
  addSpare(p, 1);
  addSpare(p, 2);
  const bodies: string[] = [];
  p.w.checkpoints.hook = (point) => {
    if (point === 'pushed') for (const target of ['app-a', 'app-b']) bodies.push(p.w.destinations.a.heldAt(target, 'ADMIN_KEY') ?? '');
    return Promise.resolve();
  };
  await takeOne(p);
  await p.w.settle();
  assert.ok(bodies.includes(spareValue(1)));
  assert.equal(bodies.includes(spareValue(2)), false);
  for (const gen of p.w.store.gens(KEY)) assert.notEqual(await valueOf(p, gen.gen), spareValue(2));
  // The delivery route reads a delivery's generation file and the lend answer is the key's current generation file: neither reads a spare file.
  assert.deepEqual(p.w.store.deliveries().filter((d) => d.keyref === KEY), [], 'no delivery names the admin key');
  const current = p.w.store.key(KEY)?.genCurrent;
  assert.ok(current !== undefined);
  assert.equal(await valueOf(p, current), spareValue(1), 'the lend answer is the taken spare, never the second one');
});

// --- the box's wiring: tick, executor, routes, paste ------------------------------------------------------------------------------

const PKEY = `${PASTE_PLATFORM}/shop/ADMIN_KEY`;
const PCURRENT = pasteValue('c'.repeat(32));
const pspare = (n: number): string => pasteValue(n.toString(16).padStart(32, '0'));

/** An admin key of the paste-only platform, due (last rotated 200 days ago), put straight into the stores. Grace is one hour. */
function seedPoolKey(w: RoutesWorld): void {
  w.parts.meta.putKey({ keyref: PKEY, platform: PASTE_PLATFORM, name: 'ADMIN_KEY', projects: ['shop'], class: 'admin', status: 'works', gen_current: 1, schedule: { rotate_every_days: 90, grace_hours: 1, next_due_at: null, expires_at: null }, coverage: null, last_use_at: null });
  w.rotation.store.putKeyInfo(PKEY, { scopeItems: ['admin'], location: {}, rotatedAt: w.clock.now() - 200 * DAY, markAdmin: true });
  w.parts.vault.put(PKEY, 1, Buffer.from(PCURRENT));
  w.rotation.store.putGen({ keyref: PKEY, gen: 1, status: 'current', platformKeyId: null, location: {} });
}

function addPoolSpare(w: RoutesWorld, n: number, o: Omit<Partial<NewSpare>, 'value' | 'keyref'> & { readonly accepted?: false } = {}): number {
  const { accepted, ...extra } = o;
  if (accepted !== false) w.accepted.add(pspare(n));
  return w.rotation.spares.insert({ keyref: PKEY, value: Buffer.from(pspare(n)), pasteId: 'apr_spares', ...extra }).seq;
}

async function poolRoutes(t: TestContext, source?: (real: PlatformSource) => PlatformSource): Promise<RoutesWorld> {
  const w = await routesWorld(t, { pasteOnly: true, ...(source === undefined ? {} : { source }) });
  seedPoolKey(w);
  return w;
}

const rotateAction = { kind: 'rotate_key', keyref: PKEY } as const;
const execute = async (w: RoutesWorld) => {
  const run = w.rotation.executors.rotate_key;
  assert.ok(run);
  return run({ approvalId: 'apr_exec', revision: 1, action: rotateAction, requester: { kind: 'box' }, proof: undefined });
};
const pasteTasks = (w: RoutesWorld): number => (w.parts.db.prepare("SELECT count(*) AS n FROM paste_tasks WHERE slot = ? AND requester = 'box'").get(`rotate_key:${PKEY}`) as { n: number }).n;
const approvalsOf = (w: RoutesWorld): number => (w.parts.db.prepare("SELECT count(*) AS n FROM approvals WHERE action_json LIKE '%rotate_key%'").get() as { n: number }).n;
const statusOf = (w: RoutesWorld): string | undefined => w.parts.meta.snapshot().keys.find((k) => k.keyref === PKEY)?.status;
const errorOf = (reply: { json(): unknown }): { code: string; detail?: { code?: string } } => (reply.json() as { error: { code: string; detail?: { code?: string } } }).error;

/** Decides the one pending approval on the phone. */
async function decideOne(w: RoutesWorld, decision: 'approve' | 'deny'): Promise<void> {
  const [item] = await w.queue();
  assert.ok(item, 'an approval is pending');
  const reply = await w.decide(item.approval_id, decision, w.proofFor(item, undefined, undefined, decision));
  assert.ok(reply.status < 300, reply.body);
}

test('KBOX-71 negative control: a key with no spares is rotated by paste from the tick, the executor and POST /api/rotations, as before', async (t) => {
  const w = await poolRoutes(t);
  w.rotation.tick();
  assert.equal(pasteTasks(w), 1, 'the tick opened a paste task');
  assert.equal(approvalsOf(w), 0);
  assert.equal(statusOf(w), 'awaiting_paste');
  assert.deepEqual(await execute(w), { result: 'failed', reason: 'paste_required' });

  const v = await poolRoutes(t);
  const reply = await v.api('/api/rotations', { json: { keyref: PKEY } });
  assert.equal(reply.status, 202, reply.body);
  assert.deepEqual(Object.keys(reply.json() as object), ['paste_task_id']);
  assert.throws(() => v.rotation.orchestrator.start({ keyref: PKEY, origin: 'approval' }), (e: unknown) => e instanceof Error && JSON.stringify(e).includes('no_issuer'));
});

test('KBOX-71 negative control: a paste key whose box paste task expired waits 24 h before the next, as before', async (t) => {
  const w = await poolRoutes(t);
  w.rotation.tick();
  w.clock.advance(14 * DAY + 1);
  w.rotation.tick();
  assert.equal(pasteTasks(w), 1, 'none within 24 h of the expiry');
  w.clock.advance(DAY);
  w.rotation.tick();
  assert.equal(pasteTasks(w), 2);
});

test('KBOX-71 proposalRefusal: a key whose verifier does not apply is refused no_verifier with or without a usable spare', async (t) => {
  const none = (real: PlatformSource): PlatformSource => ({
    ...real,
    platform: (id) => {
      const kit = real.platform(id);
      const verifier = kit?.verifier;
      return kit === undefined || verifier === undefined || id !== PASTE_PLATFORM ? kit : { ...kit, verifier: { ...verifier, appliesTo: () => false } };
    },
  });
  const w = await poolRoutes(t, none);
  for (const spare of [false, true]) {
    if (spare) addPoolSpare(w, 1);
    const reply = await w.api('/api/rotations', { json: { keyref: PKEY } });
    assert.deepEqual([reply.status, errorOf(reply).detail?.code], [422, 'no_verifier'], `spare ${String(spare)}`);
  }
});

test('KBOX-71 with one usable spare the due tick opens an approval and no paste task; approving it runs to current with the spare value', async (t) => {
  const w = await poolRoutes(t);
  const seq = addPoolSpare(w, 1);
  w.rotation.tick();
  assert.equal(pasteTasks(w), 0);
  assert.equal(approvalsOf(w), 1);
  assert.equal(statusOf(w), 'awaiting_approval');
  assert.deepEqual(await execute(w), { result: 'done' });
  const run = w.rotation.store.activeRunOf(PKEY);
  assert.equal(run?.origin, 'spare');
  await w.rotation.orchestrator.idle();
  w.clock.advance(2 * HOUR);
  await w.rotation.orchestrator.idle();
  assert.equal(w.rotation.store.gen(PKEY, 2)?.status, 'current');
  assert.equal(w.rotation.store.gen(PKEY, 2)?.platformKeyId, null);
  assert.equal(Buffer.from(await bytesOf(w.parts.vault.lend(PKEY, 2))).toString('utf8'), pspare(1));
  assert.equal(w.rotation.spares.get(PKEY, seq)?.status, 'taken');
  assert.equal(pasteTasks(w), 0, 'no paste');
});

test('KBOX-71 POST /api/rotations for a key with a usable spare answers 202 with an approval id', async (t) => {
  const w = await poolRoutes(t);
  addPoolSpare(w, 1);
  const reply = await w.api('/api/rotations', { json: { keyref: PKEY } });
  assert.equal(reply.status, 202, reply.body);
  assert.deepEqual(Object.keys(reply.json() as object), ['approval_id']);
  assert.equal(statusOf(w), 'awaiting_approval');
});

test('KBOX-71 start with origin spare and no usable spare is refused pool_empty; with another origin and no value it is still no_issuer', async (t) => {
  const w = await poolRoutes(t);
  const codeOf = (origin: 'spare' | 'approval'): string => {
    try {
      w.rotation.orchestrator.start({ keyref: PKEY, origin });
      return 'started';
    } catch (error) {
      return JSON.stringify(error);
    }
  };
  assert.match(codeOf('spare'), /pool_empty/);
  addPoolSpare(w, 1, { expiresAt: w.clock.now() + DAY });
  assert.match(codeOf('spare'), /pool_empty/, 'a spare expiring inside grace plus 2 days is not usable');
  assert.match(codeOf('approval'), /no_issuer/);
  assert.equal(w.rotation.store.activeRunOf(PKEY), undefined);
});

test('KBOX-71 every spare dead gives pool_exhausted, one failure notice, no paste task at once, and one box paste task once 24 h have passed', async (t) => {
  const w = await poolRoutes(t);
  addPoolSpare(w, 1, { accepted: false });
  addPoolSpare(w, 2, { accepted: false });
  w.rotation.tick();
  await decideOne(w, 'approve');
  assert.deepEqual(await execute(w), { result: 'done' });
  await w.rotation.orchestrator.idle();
  const run = w.rotation.store.runs().find((r) => r.keyref === PKEY);
  assert.deepEqual([run?.state, run?.reasonCode], ['failed', 'pool_exhausted']);
  assert.equal(w.parts.events.after(0).filter((e) => e.kind === 'rotation.failed').length, 1);
  w.rotation.tick();
  assert.equal(pasteTasks(w), 0, 'no paste task at once');
  w.clock.advance(DAY + 1);
  w.rotation.tick();
  assert.equal(pasteTasks(w), 1);
});

test('KBOX-71 KBOX-52 an approval refused while the key had spares, then the spares expiring: no paste task opens until 7 days after the refusal', async (t) => {
  const w = await poolRoutes(t);
  addPoolSpare(w, 1, { expiresAt: w.clock.now() + 4 * DAY });
  w.rotation.tick();
  assert.equal(approvalsOf(w), 1);
  await decideOne(w, 'deny');
  const refusedAt = w.clock.now();
  w.clock.advance(3 * DAY);
  w.rotation.tick();
  assert.equal(pasteTasks(w), 0, 'the spare expired: the key is a paste key now, and the refusal still holds');
  w.clock.advance(refusedAt + 7 * DAY - 1 - w.clock.now());
  w.rotation.tick();
  assert.equal(pasteTasks(w), 0);
  w.clock.advance(2);
  w.rotation.tick();
  assert.equal(pasteTasks(w), 1);
});

test('KBOX-71 KBOX-12 a pending rotate_key paste task offers a usable spare, and use_spare with the proof starts the spare run', async (t) => {
  const w = await poolRoutes(t);
  const opened = await w.api('/api/rotations', { json: { keyref: PKEY } });
  const id = (opened.json() as { paste_task_id: string }).paste_task_id;
  const cookie = await w.view();
  const page = async (): Promise<PasteView & { readonly lines: readonly string[] }> => (await w.call(`/p/${id}`, { cookie })).json() as PasteView & { readonly lines: readonly string[] };
  const empty = await page();
  assert.equal(empty.lines.some((l) => l.startsWith('Use a spare key instead')), false);
  const refused = await w.call(`/p/${id}`, { cookie, json: { use_spare: true, proof: w.pasteProof(empty) } });
  assert.deepEqual([refused.status, errorOf(refused).detail?.code], [422, 'pool_empty']);
  assert.equal(w.rotation.paste.hasPending(`rotate_key:${PKEY}`), true, 'the task stays pending');

  addPoolSpare(w, 1);
  const offered = await page();
  assert.ok(offered.lines.includes('Use a spare key instead (1 held).'), offered.lines.join(' | '));
  const used = await w.call(`/p/${id}`, { cookie, json: { use_spare: true, proof: w.pasteProof(offered) } });
  assert.equal(used.status, 201, used.body);
  assert.equal(w.rotation.store.runs().find((r) => r.keyref === PKEY)?.origin, 'spare');
  assert.equal(w.rotation.paste.hasPending(`rotate_key:${PKEY}`), false);
  await w.rotation.orchestrator.idle();
});

test('KBOX-71 the sweep: the taken spare file stays until promote and is then deleted, and keys.expires_at takes the spare expiry', async (t) => {
  const kept: boolean[] = [];
  const box: { w?: RoutesWorld } = {};
  const seen = (point: Point): void => {
    const at = box.w;
    if (point !== 'issuing' || at === undefined) return;
    at.rotation.tick();
    kept.push(at.parts.vault.generations(spareRef(PKEY)).length === 1);
  };
  const w = await routesWorld(t, { pasteOnly: true, checkpoint: seen });
  box.w = w;
  seedPoolKey(w);
  const expiresAt = w.clock.now() + 400 * DAY;
  const seq = addPoolSpare(w, 1, { platformKeyId: 'pk_bound', expiresAt });
  assert.equal(w.rotation.store.key(PKEY)?.expiresAt, null);
  w.rotation.orchestrator.start({ keyref: PKEY, origin: 'spare' });
  await w.rotation.orchestrator.idle();
  assert.deepEqual(kept, [true], 'the tick before promote kept the file');
  w.clock.advance(2 * HOUR);
  await w.rotation.orchestrator.idle();
  assert.equal(w.rotation.store.gen(PKEY, 2)?.status, 'current');
  assert.deepEqual(w.parts.vault.generations(spareRef(PKEY)), [seq]);
  const before = w.parts.events.head();
  w.rotation.tick();
  assert.deepEqual(w.parts.vault.generations(spareRef(PKEY)), []);
  assert.equal(w.rotation.store.key(PKEY)?.expiresAt, expiresAt);
  const changedFor = (since: number): number => w.parts.events.after(since).filter((e) => e.kind === 'key.changed' && e.data['keyref'] === PKEY).length;
  assert.equal(changedFor(before), 1, 'the promote sweep wrote exactly one key.changed for the key');
  const second = w.parts.events.head();
  w.rotation.tick();
  assert.equal(w.rotation.store.key(PKEY)?.expiresAt, expiresAt, 'a second sweep repeats nothing');
  assert.equal(changedFor(second), 0, 'a second sweep writes no key.changed');
});

test('KBOX-71 release: a spare left claimed by an ended run goes back to held, or becomes taken when gen_new has a row, never held', async (t) => {
  const w = await poolRoutes(t);
  const seq = addPoolSpare(w, 1);
  const { store, spares } = w.rotation;
  const ended = (runId: string, genNew: number, stored: boolean): void => {
    store.openRun({ runId, keyref: PKEY, state: 'issuing', genOld: 1, genNew, intentName: `kbox_${runId}`, origin: 'spare' });
    assert.equal(spares.claim(PKEY, runId, HOUR)?.seq, seq);
    if (stored) {
      w.parts.vault.put(PKEY, genNew, Buffer.from(pspare(1)));
      store.putGen({ keyref: PKEY, gen: genNew, status: 'pending', platformKeyId: null, location: {} });
    }
    store.update(runId, { state: 'abandoned', failedAt: w.clock.now() });
  };
  ended('run_aaaa', 2, false);
  w.rotation.tick();
  assert.deepEqual([spares.get(PKEY, seq)?.status, spares.get(PKEY, seq)?.runId], ['held', null]);
  ended('run_bbbb', 2, true);
  w.rotation.tick();
  assert.deepEqual([spares.get(PKEY, seq)?.status, spares.get(PKEY, seq)?.takenGen], ['taken', 2]);
});


// --- review rulings (2026-12-22): lost, other lend failures, cannot_compare, no control, a missed return ---------------------------------

test('KBOX-71 ruling 2 a held spare whose file is gone is dead lost: one spare_lost notice per run, and a lost death is not one of the two: catches a silent kill and a counted lost', async (t) => {
  const p = await pool(t);
  const gone = [addSpare(p, 1), addSpare(p, 2)];
  const rejected = addSpare(p, 3, { accepted: false });
  const good = addSpare(p, 4);
  for (const seq of gone) p.w.parts.vault.retire(spareRef(KEY), seq);
  await takeOne(p);
  await p.w.settle();
  assert.deepEqual(gone.map((s) => [spareOf(p, s)?.status, spareOf(p, s)?.deadCode]), [['dead', 'lost'], ['dead', 'lost']]);
  assert.equal(notices(p.w, 'spare_lost'), 1, 'two lost spares in one run, one notice');
  assert.deepEqual([spareOf(p, rejected)?.status, spareOf(p, rejected)?.deadCode], ['dead', 'verifier_rejected']);
  assert.equal(spareOf(p, good)?.status, 'taken', 'two lost and one rejected: the lost are not among the two deaths');
  assert.equal(notices(p.w, 'spare_dead'), 1, 'the lost ones sent no spare_dead');
  assert.equal(notices(p.w, 'spare_lost'), 1);
});

test('KBOX-71 ruling 2 a lend that fails for any reason but an absent file fails the run and the spare stays held, never lost: catches an absent test that is a catch-all', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  const vault = p.w.parts.vault;
  const lend = vault.lend.bind(vault);
  vault.lend = (ref, gen) => {
    if (ref === spareRef(KEY)) throw new VaultError('read_failed', 'EIO');
    return lend(ref, gen);
  };
  await takeOne(p);
  await p.w.settle();
  assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.failedStep], ['failed', 'issuing']);
  assert.deepEqual([spareOf(p, seq)?.status, spareOf(p, seq)?.deadCode, spareOf(p, seq)?.runId], ['held', null, null]);
  assert.equal(notices(p.w, 'spare_lost'), 0);
});

test('KBOX-71 ruling 3 (d) an unreadable current generation fails the run cannot_compare and the spare is held: fail closed', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.w.parts.vault.retire(KEY, 1);
  await takeOne(p);
  assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.reasonCode], ['failed', 'cannot_compare']);
  assert.deepEqual([spareOf(p, seq)?.status, spareOf(p, seq)?.runId], ['held', null]);
});

test('KBOX-71 ruling 3 (d) an unreadable grace generation fails the run cannot_compare and the spare is held: fail closed', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.w.store.putGen({ keyref: KEY, gen: 2, status: 'grace', platformKeyId: null, location: { region: 'eu' } });
  await takeOne(p);
  assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.reasonCode], ['failed', 'cannot_compare']);
  assert.deepEqual([spareOf(p, seq)?.status, spareOf(p, seq)?.runId], ['held', null]);
});

test('KBOX-71 ruling 1 a bound spare on an entry with no spare control fails the run spare_unreachable, makes no call and the spare stays held', async (t) => {
  const p = await pool(t, { control: false });
  const seq = addInactive(p, 1);
  await takeOne(p);
  assert.deepEqual([runOf(p)[0]?.state, runOf(p)[0]?.reasonCode], ['failed', 'spare_unreachable']);
  assert.deepEqual([spareOf(p, seq)?.status, spareOf(p, seq)?.platformState], ['held', 'inactive']);
  assert.deepEqual(p.control.calls, []);
});

test('KBOX-71 (a) a resumed take whose release changes no row fails the run spare_moved, never goes on: catches an (a) that drops its compare-and-set', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.w.checkpoints.arm('spare_claimed');
  await takeOne(p);
  const run = runOf(p)[0];
  assert.ok(run !== undefined);
  // The generation row is there while the spare is still claimed (the state the take's one transaction rules out); a trigger makes the write a miss.
  p.w.store.putGen({ keyref: KEY, gen: run.genNew, status: 'pending', platformKeyId: null, location: { region: 'eu' } });
  p.w.parts.db.exec("CREATE TRIGGER no_take BEFORE UPDATE ON key_spares WHEN NEW.status = 'taken' BEGIN SELECT RAISE(IGNORE); END");
  p.w.build();
  await p.w.orch.resume();
  await p.w.orch.idle();
  assert.equal(runOf(p)[0]?.reasonCode, 'spare_moved');
  assert.notEqual(spareOf(p, seq)?.status, 'taken');
});

test('KBOX-71 a returnSpareIn that misses (the spare is not taken with this generation) writes nothing: the generation stays, no key.changed', async (t) => {
  const p = await pool(t);
  const seq = addSpare(p, 1);
  p.w.store.putGen({ keyref: KEY, gen: 2, status: 'grace', platformKeyId: null, location: { region: 'eu' } });
  const head = p.w.parts.events.head();
  assert.throws(() => p.w.store.failSpareGen(KEY, 2, seq), (e: unknown) => JSON.stringify(e).includes('spare_moved'));
  assert.equal(p.w.store.gen(KEY, 2)?.status, 'grace', 'the generation stays as it was');
  assert.equal(spareOf(p, seq)?.status, 'held');
  assert.deepEqual(p.w.parts.events.after(head), [], 'nothing was written');
});

// --- review rulings in the box's wiring ---------------------------------------------------------------------------------------------

test('KBOX-71 the executor answers failed pool_empty for a spare key whose last usable spare went between the proposal and the start', async (t) => {
  let asked = 0;
  let spare: number | undefined;
  const box: { w?: RoutesWorld } = {};
  const w = await poolRoutes(t, (real) => ({
    ...real,
    platform: (id) => {
      // The executor reads the key's source once (the platform asked first), then `start` places the key (second): the spare goes there.
      if (id === PASTE_PLATFORM && spare !== undefined) {
        asked += 1;
        if (asked === 2) box.w?.rotation.spares.transition(PKEY, spare, { status: 'held' }, { status: 'dead', code: 'expired' });
      }
      return real.platform(id);
    },
  }));
  box.w = w;
  spare = addPoolSpare(w, 1);
  assert.deepEqual(await execute(w), { result: 'failed', reason: 'pool_empty' });
  assert.equal(w.rotation.store.activeRunOf(PKEY), undefined);
});

test('KBOX-71 KBOX-52 negative control: a key whose only requests are approvals (no spares anywhere) waits 7 days after a refusal and then asks again, as before', async (t) => {
  const w = await routesWorld(t);
  const FKEY = 'fake/shop/ADMIN_KEY';
  w.parts.meta.putKey({ keyref: FKEY, platform: 'fake', name: 'ADMIN_KEY', projects: ['shop'], class: 'admin', status: 'works', gen_current: 1, schedule: { rotate_every_days: 90, grace_hours: 1, next_due_at: null, expires_at: null }, coverage: null, last_use_at: null });
  w.rotation.store.putKeyInfo(FKEY, { scopeItems: ['admin'], location: {}, rotatedAt: w.clock.now() - 200 * DAY, markAdmin: true });
  w.parts.vault.put(FKEY, 1, Buffer.from(`fk-${'c'.repeat(32)}`));
  w.rotation.store.putGen({ keyref: FKEY, gen: 1, status: 'current', platformKeyId: null, location: {} });
  w.rotation.tick();
  assert.equal(approvalsOf(w), 1);
  assert.equal(w.rotation.spares.list(FKEY).length, 0);
  await decideOne(w, 'deny');
  const refusedAt = w.clock.now();
  w.clock.advance(refusedAt + 7 * DAY - 1 - w.clock.now());
  w.rotation.tick();
  assert.equal(approvalsOf(w), 1, 'still waiting just before 7 days');
  w.clock.advance(2);
  w.rotation.tick();
  assert.equal(approvalsOf(w), 2, 'asked again after 7 days');
});
