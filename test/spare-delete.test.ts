// KBOX-74 (revision 6, unit spare-delete): a key's spares end with the key. They are live values of a deletion (the check, the open, the first
// batch, the ender, the erase, the abandoned case) and the deletion page counts them. The world is delete-world; spares are made through
// spare-store's own writes, so no paste is involved. The platform's spare control is the in-memory fake, linked to the platform's accepted values
// so that an `inactive` answer ends the value the verifier is asked about.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { SpareStatusOutcome } from '../src/ports/issuer.ts';
import type { Lent } from '../src/ports/types.ts';
import type { Point } from '../src/shell/rotation-ports.ts';
import type { Action } from '../src/pure/actions.ts';
import { ApiError } from '../src/pure/errors.ts';
import { spareRef } from '../src/pure/spares.ts';
import { renderPage } from '../src/pure/words.ts';
import type { Vault } from '../src/ports/vault.ts';
import { createDeletionStore } from '../src/shell/deletion-store.ts';
import { createKeyDelete } from '../src/shell/key-delete.ts';
import type { TestContext } from 'node:test';
import { seededRandom } from './kit/index.ts';
import { FakeSpareControl } from './fakes/anthropic-keys-admin.ts';
import { EVIDENCE_PROBE, MINUTE, deleteWorld } from './support/delete-world.ts';
import type { DeleteWorld, DeletePlatform } from './support/delete-world.ts';

const KEYREF = 'fake/shop/FAKE_KEY';
const SPARES = spareRef(KEYREF);
const del = (keyref: string): Action => ({ kind: 'delete_key', keyref });

/** The spare control over the delete platform: a spare set `inactive` successfully no longer works there (the verifier answers 401). */
class LinkedControl extends FakeSpareControl {
  readonly values = new Map<string, string>();
  platform: DeletePlatform | undefined;
  constructor() {
    super({ bindsWith: [], holdsInactive: [] });
  }
  override async setStatus(id: string, to: 'active' | 'inactive', master: Lent): Promise<SpareStatusOutcome> {
    const outcome = await super.setStatus(id, to, master);
    const value = this.values.get(id);
    if (outcome === 'done' && to === 'inactive' && value !== undefined) this.platform?.pasted.delete(value);
    return outcome;
  }
}

/** A control whose master store fails: the one answer the port does not give as an outcome (KBOX-72: it propagates). */
class FailingControl extends LinkedControl {
  override setStatus(): Promise<SpareStatusOutcome> {
    return Promise.reject(new Error('the master store failed'));
  }
}

/** A control that answers `done` for every spare but one, whose call throws (the master store failed on it). */
class ThrowingOn extends LinkedControl {
  private readonly failing: string;
  constructor(failing: string) {
    super();
    this.failing = failing;
  }
  override setStatus(id: string, to: 'active' | 'inactive', master: Lent): Promise<SpareStatusOutcome> {
    return id === this.failing ? Promise.reject(new Error('the master store failed')) : super.setStatus(id, to, master);
  }
}

/** The fake entry (box-ended generations) declaring the spare control, so every ender call in these tests comes from a spare. */
async function world(t: TestContext, control: LinkedControl = new LinkedControl(), checkpoint?: (point: Point) => void | Promise<void>): Promise<{ readonly w: DeleteWorld; readonly control: LinkedControl }> {
  const w = await deleteWorld(t, { fake: { spares: control }, ...(checkpoint === undefined ? {} : { checkpoint }) });
  control.platform = w.platform;
  const master = w.platform.live.get('pk-m1');
  assert.ok(master !== undefined, 'the seeded master has a value');
  control.masters.add(master);
  await w.addKey();
  return { w, control };
}

interface Planted {
  readonly seq: number;
  readonly value: string;
}

/** A spare the platform accepts, inserted through spare-store; bound when `id` is given (the control then knows it, active). */
function plant(w: DeleteWorld, control: LinkedControl | undefined, keyref: string, id?: string): Planted {
  const value = w.platform.value();
  w.platform.pasted.add(value);
  const seq = w.rotation.spares.insert({ keyref, value: Buffer.from(value), pasteId: 'pst_test', ...(id === undefined ? {} : { platformKeyId: id }) }).seq;
  if (id !== undefined && control !== undefined) {
    control.keys.set(id, { id, name: 'spare', hint: 'sk-ant-…', status: 'active', expiresAt: null });
    control.values.set(id, value);
  }
  return { seq, value };
}

const statusOf = (w: DeleteWorld, seq: number, keyref = KEYREF): string | undefined => w.rotation.spares.get(keyref, seq)?.status;
const deadCodeOf = (w: DeleteWorld, seq: number, keyref = KEYREF): string | null | undefined => w.rotation.spares.get(keyref, seq)?.deadCode;
const hasFile = (w: DeleteWorld, seq: number, keyref = KEYREF): boolean => w.parts.vault.generations(spareRef(keyref)).includes(seq);
const stored = (w: DeleteWorld, keyref = KEYREF): boolean => w.rotation.store.key(keyref) !== undefined;
const pushes = (w: DeleteWorld): readonly string[] => w.push.sent.filter((m) => m.kind === 'delete_waiting').map((m) => m.title);
const notices = (w: DeleteWorld): number => w.events('box.notice').filter((n) => n['code'] === 'delete_waiting').length;

function refusal(check: () => void): string {
  try {
    check();
    return 'ok';
  } catch (error) {
    if (!(error instanceof ApiError)) throw error;
    return `${error.code}/${error.detail !== undefined && 'code' in error.detail ? error.detail.code : ''}`;
  }
}

/** A spare in each state the check must look at; the key's spare that is none of them is not made here. */
function toStatus(w: DeleteWorld, keyref: string, seq: number, status: 'held' | 'dead' | 'taken'): void {
  const spares = w.rotation.spares;
  if (status === 'dead') assert.ok(spares.transition(keyref, seq, { status: 'held' }, { status: 'dead', code: 'refused' }));
  if (status === 'taken') {
    assert.ok(spares.transition(keyref, seq, { status: 'held' }, { status: 'claimed', runId: 'run_0000000000000009' }));
    assert.ok(spares.transition(keyref, seq, { status: 'claimed', runId: 'run_0000000000000009' }, { status: 'taken', takenGen: 2 }));
  }
}

// ------------------------------------------------------------------------------------------------------ the check

test('KBOX-74 the check counts a held, a dead and a taken-not-cleaned spare as live values: cannot_confirm while one has no proof path, accepted once each has one', async (t) => {
  // Evidence by listing only: the key's own generation (a platform key id) has a path, a spare with no id has none (its value cannot be listed).
  const w = await deleteWorld(t, { fake: { revokedEvidence: { lister: { probe: EVIDENCE_PROBE } } } });
  const check = (keyref: string): string => refusal(() => w.rotation.deletion.precheck(del(keyref)));
  const key = async (name: string): Promise<string> => w.addKey({ keyref: `fake/shop/${name}`, name });
  const plain = await key('PLAIN');
  assert.equal(check(plain), 'ok', 'with no spare the key has a path');

  for (const status of ['held', 'dead', 'taken'] as const) {
    const unbound = await key(`UNBOUND_${status.toUpperCase()}`);
    const spare = plant(w, undefined, unbound);
    toStatus(w, unbound, spare.seq, status);
    assert.equal(check(unbound), 'rejected/cannot_confirm', `an unbound ${status} spare has no proof path`);

    const bound = await key(`BOUND_${status.toUpperCase()}`);
    const kept = plant(w, undefined, bound, `sk-${status}`);
    toStatus(w, bound, kept.seq, status);
    assert.equal(check(bound), 'ok', `a bound ${status} spare is provable by its listing`);
  }

  const gone = await key('GONE');
  const lost = plant(w, undefined, gone);
  w.parts.vault.retire(spareRef(gone), lost.seq);
  assert.equal(check(gone), 'ok', 'a spare with no file is not a live value');
  const proven = await key('PROVEN');
  const done = plant(w, undefined, proven);
  toStatus(w, proven, done.seq, 'dead');
  assert.ok(w.rotation.spares.transition(proven, done.seq, { status: 'dead' }, { status: 'proven' }));
  w.parts.vault.retire(spareRef(proven), done.seq);
  assert.equal(check(proven), 'ok', 'a proven spare is not a live value');
});

// ------------------------------------------------------------------------------------------------------ the open

test('KBOX-74 the open transaction kills the held, settling and claimed spares dead key_deleting (one spare.dead audit each) and leaves taken, dead and proven alone', async (t) => {
  const { w, control } = await world(t);
  const held = plant(w, control, KEYREF);
  const settling = plant(w, control, KEYREF);
  const claimed = plant(w, control, KEYREF);
  const taken = plant(w, control, KEYREF);
  const dead = plant(w, control, KEYREF);
  const proven = plant(w, control, KEYREF);
  assert.ok(w.rotation.spares.transition(KEYREF, settling.seq, { status: 'held' }, { status: 'settling' }));
  assert.ok(w.rotation.spares.transition(KEYREF, claimed.seq, { status: 'held' }, { status: 'claimed', runId: 'run_0000000000000008' }));
  toStatus(w, KEYREF, taken.seq, 'taken');
  toStatus(w, KEYREF, dead.seq, 'dead');
  toStatus(w, KEYREF, proven.seq, 'dead');
  assert.ok(w.rotation.spares.transition(KEYREF, proven.seq, { status: 'dead' }, { status: 'proven' }));

  await w.approveDelete(KEYREF);

  for (const spare of [held, settling, claimed]) {
    assert.equal(statusOf(w, spare.seq), 'dead', `spare ${spare.seq}`);
    assert.equal(deadCodeOf(w, spare.seq), 'key_deleting', `spare ${spare.seq}`);
  }
  assert.equal(statusOf(w, taken.seq), 'taken');
  assert.equal(statusOf(w, dead.seq), 'dead');
  assert.equal(deadCodeOf(w, dead.seq), 'refused', 'a dead spare keeps its own code');
  assert.equal(statusOf(w, proven.seq), 'proven');
  const audited = w.audits('spare.dead').map((a) => a.detail);
  assert.deepEqual(
    audited,
    [held, settling, claimed].map((s) => ({ seq: s.seq, code: 'key_deleting' })),
  );
});

test('KBOX-74 the deletion executor whose open is refused run_exists (a run opened after its check) answers run_open and kills no spare', async (t) => {
  const { w, control } = await world(t);
  const spare = plant(w, control, KEYREF);
  const real = createDeletionStore(w.parts.db, w.clock, w.parts.hub);
  // The race the open guards against: a run of the key appears between the executor's check and its open.
  const racing = { ...real, open: (input: Parameters<typeof real.open>[0]): void => {
    w.rotation.store.openRun({ runId: 'run_0000000000000001', keyref: KEYREF, state: 'pushing', genOld: 1, genNew: 2, intentName: 'kbox_x', origin: 'owner' });
    real.open(input);
  } };
  const deletion = createKeyDelete({
    store: w.rotation.store, ledgers: racing, source: w.source, vault: w.parts.vault, spares: w.rotation.spares, meta: w.parts.meta, approvals: w.approve.approvals,
    expireNaming: () => undefined, orchestrator: { isLeased: () => false, launch: () => undefined }, audit: w.parts.audit, clock: w.clock, random: seededRandom(5),
  });
  const result = await deletion.executor({ approvalId: 'apr_AAAAAAAAAAAAAAAA', revision: 1, action: del(KEYREF), requester: { kind: 'token', label: 'ctl-1' }, proof: undefined });
  assert.deepEqual(result, { result: 'failed', reason: 'run_open' });
  assert.equal(statusOf(w, spare.seq), 'held');
  assert.equal(deadCodeOf(w, spare.seq), null);
  assert.deepEqual(w.audits('spare.dead'), []);
});

// ------------------------------------------------------------------------------------------------------ the first batch and the ender

test('KBOX-74 retireBatch with spare seqs proves them in the transaction that retires the generations; with none it writes no spare row', async (t) => {
  const { w, control } = await world(t);
  const dead = plant(w, control, KEYREF);
  const held = plant(w, control, KEYREF);
  toStatus(w, KEYREF, dead.seq, 'dead');
  const ledgers = createDeletionStore(w.parts.db, w.clock, w.parts.hub);
  ledgers.retireBatch(KEYREF, 'run_none', [], false);
  assert.equal(statusOf(w, dead.seq), 'dead', 'no seqs: no spare row written');
  ledgers.retireBatch(KEYREF, 'run_none', [1], false, [dead.seq, held.seq]);
  assert.equal(w.rotation.store.gen(KEYREF, 1)?.status, 'retired');
  assert.equal(statusOf(w, dead.seq), 'proven', 'a dead spare is proven with the generation');
  assert.equal(statusOf(w, held.seq), 'held', 'a row no longer dead is skipped');
});

test('KBOX-74 the first batch ends the spares and the grace generation together, proves them in one retireBatch, deletes the spare files after it, and only then ends the current generation', async (t) => {
  const { w, control } = await world(t);
  const spare = plant(w, control, KEYREF, 'sk-first');
  const run = w.rotation.orchestrator.start({ keyref: KEYREF, origin: 'owner' });
  await w.rotation.orchestrator.idle();
  assert.equal(w.rotation.store.run(run.runId)?.state, 'grace');
  assert.equal(w.rotation.store.gen(KEYREF, 1)?.status, 'grace');

  await w.approveDelete(KEYREF);
  assert.deepEqual(
    control.calls,
    [{ id: 'sk-first', to: 'inactive' }],
    'the bound spare is set inactive once, in the first batch',
  );
  assert.equal(w.rotation.store.gen(KEYREF, 1)?.status, 'grace', 'nothing retired on the first verdict');
  await w.pass(MINUTE);
  assert.equal(w.rotation.store.gen(KEYREF, 1)?.status, 'retired', 'the grace generation went with the spare');
  assert.equal(statusOf(w, spare.seq), 'proven');
  assert.equal(hasFile(w, spare.seq), false, 'its file is deleted after the transaction');
  assert.equal(w.rotation.store.gen(KEYREF, 2)?.status, 'current', 'the current generation is still live: it comes after the first batch');
  assert.equal(stored(w), true);
  assert.deepEqual(
    w.audits('spare.proven').map((a) => a.detail),
    [{ seq: spare.seq }],
  );
  await w.pass(5 * MINUTE);
  assert.equal(stored(w), false, 'the current generation was ended and the key erased');
  assert.equal(control.calls.length, 1, 'no second status call for the spare');
});

test('KBOX-74 a bound spare gets one inactive call each and the deletion goes on with no owner, no push and one state_set audit each', async (t) => {
  const { w, control } = await world(t);
  const a = plant(w, control, KEYREF, 'sk-a');
  const b = plant(w, control, KEYREF, 'sk-b');
  await w.approveDelete(KEYREF);
  await w.pass(10 * MINUTE);
  assert.deepEqual(control.calls, [
    { id: 'sk-a', to: 'inactive' },
    { id: 'sk-b', to: 'inactive' },
  ]);
  assert.deepEqual(
    w.audits('spare.state_set').map((x) => x.detail),
    [
      { seq: a.seq, to: 'inactive', outcome: 'done', outside: false },
      { seq: b.seq, to: 'inactive', outcome: 'done', outside: false },
    ],
  );
  assert.equal(stored(w), false);
  assert.deepEqual(pushes(w), [], 'the box ended every value: the owner is never asked');
  assert.equal(w.parts.vault.generations(SPARES).length, 0);
});

test('KBOX-74 done and absent count as ended; refused, unreachable and master_refused are tried again on the deletion own backoff', async (t) => {
  const { w, control } = await world(t);
  const kept = plant(w, control, KEYREF, 'sk-retry');
  const absent = plant(w, control, KEYREF, 'sk-absent');
  control.tell('sk-retry', 'refused', 'unreachable', 'master_refused');
  control.keys.delete('sk-absent'); // the platform holds no such key any more, and its value no longer works
  w.platform.pasted.delete(absent.value);
  const id = await w.approveDelete(KEYREF);
  const attempts = (): number | undefined => w.rotation.store.run((w.parts.db.prepare('SELECT run_id FROM key_deletions WHERE approval_id = ?').get(id) as { run_id: string }).run_id)?.attempts;
  assert.equal(control.calls.filter((c) => c.id === 'sk-retry').length, 1);
  assert.equal(attempts(), 1, 'the first refusal is an attempt that did not end it');
  await w.pass(30_000);
  assert.equal(control.calls.filter((c) => c.id === 'sk-retry').length, 1, 'not before the backoff (1 minute)');
  await w.pass(30_000);
  assert.equal(control.calls.filter((c) => c.id === 'sk-retry').length, 2);
  await w.pass(2 * MINUTE);
  assert.equal(control.calls.filter((c) => c.id === 'sk-retry').length, 3, 'the second wait is longer (2 minutes)');
  await w.pass(10 * MINUTE);
  // The erase removes every key_spares row, so the proof is read from its audit, written when the proof was committed.
  assert.deepEqual(
    w.audits('spare.proven').map((a) => (a.detail as { seq: number }).seq).sort((x, y) => x - y),
    [kept.seq, absent.seq].sort((x, y) => x - y),
    'both spares were proven; absent counted as ended and the verifier agreed',
  );
  assert.deepEqual(
    w.audits('spare.state_set')
      .filter((a) => (a.detail as { seq: number }).seq === kept.seq)
      .map((a) => (a.detail as { outcome: string }).outcome),
    ['refused', 'unreachable', 'master_refused', 'done'],
  );
  assert.equal(stored(w), false);
});

for (const outcome of ['refused', 'master_refused'] as const) {
  test(`KBOX-74 a bound spare that answers ${outcome} while its value is rejected is proven by the evidence after two dead verdicts, with one state_set row and no retry first`, async (t) => {
    const { w, control } = await world(t);
    const spare = plant(w, control, KEYREF, 'sk-dead');
    control.tell('sk-dead', outcome, outcome, outcome);
    w.platform.pasted.delete(spare.value); // the owner archived it by hand: the verifier rejects it whatever the call answers
    await w.approveDelete(KEYREF);
    await w.pass(MINUTE);
    assert.equal(statusOf(w, spare.seq), 'proven', 'the answer never holds the batch back');
    assert.deepEqual(
      w.audits('spare.state_set').map((a) => a.detail),
      [{ seq: spare.seq, to: 'inactive', outcome, outside: false }],
    );
    await w.pass(5 * MINUTE);
    assert.equal(stored(w), false, 'the key was erased');
  });
}

test('KBOX-74 each spare.state_set audit is written as its answer comes: a throw on the second spare leaves the first one audited', async (t) => {
  const { w } = await world(t, new ThrowingOn('sk-2'));
  const a = plant(w, undefined, KEYREF, 'sk-1');
  const b = plant(w, undefined, KEYREF, 'sk-2');
  await w.approveDelete(KEYREF);
  assert.ok(w.audits('rotation.drive_failed').length >= 1, 'the throw still fails the step');
  const seqs = w.audits('spare.state_set').map((x) => (x.detail as { seq: number }).seq);
  assert.ok(seqs.includes(a.seq), 'the first spare was ended and its answer audited');
  assert.ok(!seqs.includes(b.seq), 'the second one has no answer');
});

test('KBOX-74 the key.delete_unconfirmed ender weighs a spare the box ends as retirer and an owner-ended spare as owner (the weakest wins, as for generations, whose own ender is issuer)', async (t) => {
  const { w, control } = await world(t);
  plant(w, control, KEYREF, 'sk-box');
  control.tell('sk-box', 'refused');
  const id = await w.approveDelete(KEYREF);
  const runId = (w.parts.db.prepare('SELECT run_id FROM key_deletions WHERE approval_id = ?').get(id) as { run_id: string }).run_id;
  assert.deepEqual(w.audits('key.delete_unconfirmed').map((a) => a.detail), [{ run_id: runId, ender: 'retirer' }]);

  const other = await world(t);
  plant(other.w, other.control, KEYREF);
  const otherId = await other.w.approveDelete(KEYREF);
  const otherRun = (other.w.parts.db.prepare('SELECT run_id FROM key_deletions WHERE approval_id = ?').get(otherId) as { run_id: string }).run_id;
  assert.deepEqual(other.w.audits('key.delete_unconfirmed').map((a) => a.detail), [{ run_id: otherRun, ender: 'owner' }]);
});

test('KBOX-74 the check gives a spare a verifier path only when its file can be lent: an unbound spare whose file cannot be lent is cannot_confirm', async (t) => {
  let lendable = true;
  const w = await deleteWorld(t, { vault: (real: Vault): Vault => ({ ...real, lend: (ref, gen) => (!lendable && ref === SPARES ? failLend() : real.lend(ref, gen)) }) });
  await w.addKey();
  plant(w, undefined, KEYREF);
  assert.equal(refusal(() => w.rotation.deletion.precheck(del(KEYREF))), 'ok', 'control: the same spare, lendable, has the verifier path');
  lendable = false;
  assert.equal(refusal(() => w.rotation.deletion.precheck(del(KEYREF))), 'rejected/cannot_confirm');
});

function failLend(): never {
  throw new Error('the vault cannot lend this file');
}

test('KBOX-74 an unbound spare, and any spare on an entry without spare control, takes the owner path once: one push A and one notice however often the deletion tries again', async (t) => {
  const { w, control } = await world(t);
  const bound = plant(w, control, KEYREF, 'sk-box');
  const owner = plant(w, control, KEYREF);
  await w.approveDelete(KEYREF);
  await w.pass(30 * MINUTE);
  assert.equal(pushes(w).length, 1, 'one push');
  assert.match(pushes(w)[0] ?? '', /^End the key FAKE_KEY on fake/, 'push A: the owner ends a key only they can end');
  assert.equal(notices(w), 1);
  assert.equal(stored(w), true, 'nothing is erased while a spare still works');
  assert.ok(control.calls.length >= 1);
  assert.deepEqual(
    control.calls.map((c) => c.id),
    control.calls.map(() => 'sk-box'),
    'the unbound spare is never a status call',
  );
  w.platform.pasted.delete(owner.value);
  await w.pass(10 * MINUTE);
  assert.equal(stored(w), false);
  assert.equal(pushes(w).length, 1, 'still the one');
  assert.equal(statusOf(w, bound.seq, KEYREF), undefined, 'the rows went with the key');
});

test('KBOX-74 a spare on an entry that declares no spare control is the owner path even when it carries a platform key id', async (t) => {
  const w = await deleteWorld(t);
  await w.addKey();
  plant(w, undefined, KEYREF, 'sk-stripe-like');
  await w.approveDelete(KEYREF);
  await w.pass(10 * MINUTE);
  assert.equal(pushes(w).length, 1);
});

test('KBOX-74 a throw from the spare control is the deletion step own failure: audited as a failed drive, no outcome recorded, never counted as an attempt', async (t) => {
  const { w } = await world(t, new FailingControl());
  const spare = plant(w, undefined, KEYREF, 'sk-throws');
  const id = await w.approveDelete(KEYREF);
  const runId = (w.parts.db.prepare('SELECT run_id FROM key_deletions WHERE approval_id = ?').get(id) as { run_id: string }).run_id;
  assert.ok(w.audits('rotation.drive_failed').length >= 1, 'the throw reached the drive and was audited');
  assert.deepEqual(w.audits('spare.state_set'), [], 'no outcome was made up for it');
  assert.equal(w.rotation.store.run(runId)?.attempts, 0, 'not relabelled as a spare that could not be ended');
  assert.equal(statusOf(w, spare.seq), 'dead');
  assert.equal(stored(w), true);
});

// ------------------------------------------------------------------------------------------------------ the erase

test('KBOX-74 the erase leaves no key_spares row and no file under spares/<keyref>, a file with no row and a proven row own file included, and seq starts at 1 on re-add', async (t) => {
  const { w, control } = await world(t);
  const live = plant(w, control, KEYREF, 'sk-live');
  const proven = plant(w, control, KEYREF);
  toStatus(w, KEYREF, proven.seq, 'dead');
  assert.ok(w.rotation.spares.transition(KEYREF, proven.seq, { status: 'dead' }, { status: 'proven' }), 'a crash left a proven row with its file');
  w.parts.vault.put(SPARES, 41, Buffer.from(w.platform.value()));
  assert.deepEqual(w.parts.vault.generations(SPARES), [live.seq, proven.seq, 41]);

  await w.approveDelete(KEYREF);
  await w.pass(10 * MINUTE);

  assert.equal(stored(w), false);
  assert.equal((w.parts.db.prepare('SELECT count(*) AS n FROM key_spares WHERE keyref = ?').get(KEYREF) as { n: number }).n, 0);
  assert.deepEqual(w.parts.vault.generations(SPARES), []);
  await w.addKey();
  assert.equal(plant(w, undefined, KEYREF).seq, 1, 'the key added again starts its spares at 1');
});

test('KBOX-74 the erase deletes a spare file written between its first vault loop and its transaction', async (t) => {
  const holder: { w?: DeleteWorld } = {};
  const { w } = await world(t, undefined, (point) => {
    if (point === 'delete_vault_retired') holder.w?.parts.vault.put(SPARES, 7, Buffer.from(holder.w.platform.value()));
  });
  holder.w = w;
  await w.approveDelete(KEYREF);
  await w.pass(5 * MINUTE);
  assert.equal(stored(w), false);
  assert.deepEqual(w.parts.vault.generations(SPARES), []);
});

// ------------------------------------------------------------------------------------------------------ an abandoned deletion

test('KBOX-74 an abandoned deletion leaves its spares dead key_deleting, with their files, and the key stored', async (t) => {
  const { w } = await world(t);
  const a = plant(w, undefined, KEYREF);
  const b = plant(w, undefined, KEYREF);
  const id = await w.approveDelete(KEYREF);
  const runId = (w.parts.db.prepare('SELECT run_id FROM key_deletions WHERE approval_id = ?').get(id) as { run_id: string }).run_id;
  // The release before ended the run under its own rollback, and the key is still stored: start-up closes the ledger abandoned.
  w.rotation.store.update(runId, { state: 'done' });
  await w.restart();
  assert.equal((w.parts.db.prepare('SELECT outcome FROM key_deletions WHERE approval_id = ?').get(id) as { outcome: string }).outcome, 'abandoned');
  assert.equal(stored(w), true);
  for (const spare of [a, b]) {
    assert.equal(statusOf(w, spare.seq), 'dead', 'not revived');
    assert.equal(deadCodeOf(w, spare.seq), 'key_deleting');
    assert.equal(hasFile(w, spare.seq), true, 'still held, so still watched');
  }
});

// ------------------------------------------------------------------------------------------------------ negative control

test('KBOX-74 negative control: an unbound held spare the owner named kbox_… gives one orphan_key notice and no revoke call, whatever code is written for spares', async (t) => {
  const { w } = await world(t);
  plant(w, undefined, KEYREF);
  w.platform.extra.push({ platformKeyId: 'pk-spare-stranger', name: 'kbox_namedbytheowner' });
  await w.rotation.reconciler.run();
  await w.rotation.reconciler.run();
  assert.equal(w.events('box.notice').filter((n) => n['code'] === 'orphan_key').length, 1, 'one notice, however many reconciles');
  assert.deepEqual(
    w.platform.calls.filter((c) => c.startsWith('revoke')),
    [],
    'no revoke call: revoking needs a run whose intent name it carries',
  );
});

// ------------------------------------------------------------------------------------------------------ the page

const FACTS = { platform: 'fake', ends: 'box', targets: [], grants: false, midChange: false } as const;
const pageLines = (spares?: number): readonly string[] =>
  renderPage(del(KEYREF), { requester: { kind: 'token', label: 'ctl-1' }, deletion: spares === undefined ? FACTS : { ...FACTS, spares } }).lines;

test('KBOX-74 the deletion page says "It has <n> spare keys; they are ended too." when n is above 0 and no word of spares for 0', () => {
  assert.ok(pageLines(2).includes('It has 2 spare keys; they are ended too.'));
  assert.ok(pageLines(1).includes('It has 1 spare key; it is ended too.'));
  assert.ok(!pageLines(1).some((l) => /spare keys/.test(l)));
  assert.ok(!pageLines(0).some((l) => /spare/i.test(l)));
  assert.ok(!pageLines().some((l) => /spare/i.test(l)));
});

test('KBOX-74 the page facts count the spares the deletion will end (not proven, with a file) and say the owner ends the key when one is not the box to end', async (t) => {
  const { w, control } = await world(t);
  const facts = (): { readonly spares?: number | undefined; readonly ends: string } => {
    const f = w.rotation.deletion.pageFacts(del(KEYREF)).deletion;
    assert.ok(f !== undefined);
    return f;
  };
  assert.equal(facts().spares ?? 0, 0);
  assert.equal(facts().ends, 'box');
  plant(w, control, KEYREF, 'sk-1');
  const dead = plant(w, control, KEYREF, 'sk-2');
  const proven = plant(w, control, KEYREF);
  const lost = plant(w, control, KEYREF);
  toStatus(w, KEYREF, dead.seq, 'dead');
  toStatus(w, KEYREF, proven.seq, 'dead');
  assert.ok(w.rotation.spares.transition(KEYREF, proven.seq, { status: 'dead' }, { status: 'proven' }));
  w.parts.vault.retire(SPARES, lost.seq);
  assert.equal(facts().spares, 2, 'the held and the dead one: not the proven one, not the one with no file');
  assert.equal(facts().ends, 'box', 'both are bound on an entry with spare control: the box ends them');
  plant(w, control, KEYREF);
  assert.equal(facts().spares, 3);
  assert.equal(facts().ends, 'owner', 'an unbound one is the owner to end');
});
