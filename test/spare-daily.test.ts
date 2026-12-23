// KBOX-73 (revision 6, unit spare-daily): the daily pool check. After each daily reconcile one background job reads the platform's listing once and
// keeps the box's rows true to it: a bound spare's expiry, state and death (expired, archived, absent, switched on or off outside the box), the
// rebind of a spare held unbound, and the verifier's word on the live spares. It is never in front of another job, never doubled, and a listing that
// never answers holds back nothing. Real core (`openRotation` over a real core and the real file vault), the real Anthropic entry with its
// verifier and spare control replaced by the in-memory platform of `test/fakes/spare-inactive-platform.ts`, a TimedClock for every wait.
// The low-water ask, the tick's sweep parts and the proof of dead spares are `test/spare-upkeep.test.ts`. Values are synthetic (`kbox-test` filler).
import assert from 'node:assert/strict';
import { chmodSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { SPARE_NOTICES } from '../src/pure/schemas.ts';
import { spareRef } from '../src/pure/spares.ts';
import type { FakeSpareKey } from './fakes/anthropic-keys-admin.ts';
import { settle, waitUntil } from './kit/index.ts';
import { seedRetiredKey } from './support/routes-world.ts';
import { HOUR, STRIPE, addBound, addSpare, app, audited, filesOf, finish, hintOf, notices, plant, recordState, restricted, seedKey, settleByTick, spareOf, spareWorld } from './support/spare-pool-world.ts';
import type { Probes, SpareWorld } from './support/spare-pool-world.ts';

const DAY = 24 * HOUR;
const ALL_SIX = (p: Probes): readonly string[] => p.holdsInactive;
const BINDS_ONLY = (p: Probes): readonly string[] => p.bindsWith;

/** A world with the probes the fixture proves, and one admin key of the Anthropic entry. */
async function armed(t: Parameters<typeof spareWorld>[0], proven: (p: Probes) => readonly string[] = ALL_SIX): Promise<{ s: SpareWorld; keyref: string }> {
  const s = await spareWorld(t, { proven });
  return { s, keyref: seedKey(s.w, { name: 'APP', class: 'admin' }) };
}

/** One sweep of the daily check, run to its end. */
const sweep = (s: SpareWorld): Promise<void> => s.w.rotation.daily.run();

/** The platform's listing of a key, changed (a key the platform lists, as the platform now lists it). */
function relist(s: SpareWorld, id: string, patch: Partial<Omit<FakeSpareKey, 'id'>>): void {
  const key = s.control.keys.get(id);
  assert.ok(key !== undefined, `the platform lists ${id}`);
  s.control.keys.set(id, { ...key, ...patch });
}

/** Work that another actor does while the check waits on the platform's listing: it runs once the listing is read and before the check has it. */
function duringListing(s: SpareWorld, during: () => void): void {
  const real = s.control.listAll.bind(s.control);
  s.control.listAll = async (master) => {
    const listing = await real(master);
    during();
    return listing;
  };
}

/** A listing that never answers (counted). */
function hangListing(s: SpareWorld): void {
  s.control.listAll = () => {
    s.control.listings += 1;
    return new Promise(() => undefined);
  };
}

/** The audit store failing: the next `times` appends of this action throw, and nothing is written for them. */
function failAudit(s: SpareWorld, action: string, times = 1): void {
  const audit = s.w.parts.audit;
  const real = audit.append.bind(audit);
  let left = times;
  audit.append = (event) => {
    if (event.action === action && left > 0) {
      left -= 1;
      throw new Error('the audit store failed');
    }
    return real(event);
  };
}

const deadAudits = (s: SpareWorld): readonly Readonly<Record<string, unknown>>[] => audited(s.w, 'spare.dead').map((e) => e.detail);
const stateOf = (s: SpareWorld, keyref: string, seq: number): readonly unknown[] => [spareOf(s, keyref, seq).status, spareOf(s, keyref, seq).platformState];
const failures = (s: SpareWorld): readonly Readonly<Record<string, unknown>>[] => audited(s.w, 'rotation.drive_failed').map((e) => e.detail).filter((d) => d['run_id'] === 'pool');

// --- bound spares ---------------------------------------------------------------------------------------------------------------------

test('KBOX-73 bound spares: expires_at takes the listed expiry (set, changed or cleared), and one listing serves every key of the platform', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  const other = seedKey(s.w, { name: 'OTHER', class: 'admin' });
  const at = s.w.clock.now() + 90 * DAY;
  const a = addBound(s, keyref, 'DA01');
  const b = addBound(s, other, 'DA02');
  plant(s, 'DA03');
  const cleared = addSpare(s, keyref, 'DA03', { expiresAt: at - DAY });
  relist(s, 'pk_DA01', { expiresAt: at });
  await sweep(s);
  assert.equal(spareOf(s, keyref, a.seq).expiresAt, at, 'set');
  assert.equal(spareOf(s, other, b.seq).expiresAt, null, 'unchanged');
  assert.equal(spareOf(s, keyref, cleared.seq).expiresAt, null, 'cleared: the platform lists no expiry now');
  assert.equal(s.control.listings, 1, 'one listing for the platform, not one per key');
});

test('KBOX-73 bound spares: listed expired, archived, or absent from a complete listing makes the spare dead with that code, one audit row each, no notice, its file kept', async (t) => {
  const { s, keyref } = await armed(t);
  const gone = addBound(s, keyref, 'DB01', { status: 'expired' });
  const filed = addBound(s, keyref, 'DB02', { status: 'archived' });
  const missing = addBound(s, keyref, 'DB03');
  s.control.keys.delete('pk_DB03');
  const fine = addBound(s, keyref, 'DB04');
  await sweep(s);
  assert.deepEqual([spareOf(s, keyref, gone.seq).status, spareOf(s, keyref, gone.seq).deadCode], ['dead', 'expired']);
  assert.deepEqual([spareOf(s, keyref, filed.seq).status, spareOf(s, keyref, filed.seq).deadCode], ['dead', 'archived']);
  assert.deepEqual([spareOf(s, keyref, missing.seq).status, spareOf(s, keyref, missing.seq).deadCode], ['dead', 'absent']);
  assert.equal(spareOf(s, keyref, fine.seq).status, 'held');
  assert.deepEqual(deadAudits(s), [
    { seq: gone.seq, code: 'expired' },
    { seq: filed.seq, code: 'archived' },
    { seq: missing.seq, code: 'absent' },
  ]);
  assert.equal(notices(s.w, 'spare_dead'), 0, 'the listing verdicts send no notice');
  assert.deepEqual(filesOf(s.w, keyref), [1, 2, 3, 4], 'the files are kept: the proof watch settles them');
});

test('KBOX-73 bound spares: a recorded unknown takes the listed state, and the rules then apply to what is recorded: no death, no notice', async (t) => {
  const { s, keyref } = await armed(t);
  const on = addBound(s, keyref, 'DC01');
  const off = addBound(s, keyref, 'DC02', { status: 'inactive' });
  recordState(s, on, 'unknown');
  recordState(s, off, 'unknown');
  await sweep(s);
  assert.deepEqual(stateOf(s, keyref, on.seq), ['held', 'active']);
  assert.deepEqual(stateOf(s, keyref, off.seq), ['held', 'inactive']);
  assert.deepEqual(deadAudits(s), []);
  assert.equal(notices(s.w, 'spare_switched_on'), 0);
  assert.deepEqual(s.control.arrived, [], 'and no status call');
});

test('KBOX-73 bound spares: switched on outside the box while recorded inactive, the box sets it inactive again through the settle job (audited outside: true) and sends one spare_switched_on notice per sweep', async (t) => {
  const { s, keyref } = await armed(t);
  plant(s, 'DD01');
  plant(s, 'DD02');
  const first = addSpare(s, keyref, 'DD01', { platformState: 'inactive' });
  const second = addSpare(s, keyref, 'DD02', { platformState: 'inactive' });
  await sweep(s);
  assert.equal(notices(s.w, 'spare_switched_on'), 1, 'one notice for the sweep, two spares');
  const sent = s.w.parts.events.after(0).filter((e) => e.kind === 'box.notice' && e.data['code'] === 'spare_switched_on');
  assert.deepEqual(sent.map((e) => e.data['text']), [SPARE_NOTICES.spare_switched_on]);
  await finish(s);
  assert.deepEqual(
    s.control.calls.map((c) => `${c.to} ${c.id}`),
    ['inactive pk_DD01', 'inactive pk_DD02'],
  );
  assert.deepEqual([stateOf(s, keyref, first.seq), stateOf(s, keyref, second.seq)], [['held', 'inactive'], ['held', 'inactive']]);
  assert.deepEqual(
    audited(s.w, 'spare.state_set').map((e) => e.detail['outside']),
    [true, true],
  );
  await sweep(s);
  assert.equal(notices(s.w, 'spare_switched_on'), 1, 'the next sweep finds nothing switched on');
});

test('KBOX-73 bound spares: a spare the settle job switches off on its own is not an outside case: its audit row says outside: false', async (t) => {
  const { s, keyref } = await armed(t);
  addBound(s, keyref, 'DD03');
  await settleByTick(s);
  assert.deepEqual(
    audited(s.w, 'spare.state_set').map((e) => e.detail['outside']),
    [false],
  );
});

test('KBOX-73 bound spares: switched on outside while inactive storage is off (a holdsInactive probe UNVERIFIED): the state is recorded, the notice sent, and no status call is made', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  plant(s, 'DE01');
  const spare = addSpare(s, keyref, 'DE01', { platformState: 'inactive' });
  await sweep(s);
  await finish(s);
  assert.equal(notices(s.w, 'spare_switched_on'), 1);
  assert.deepEqual(stateOf(s, keyref, spare.seq), ['held', 'active']);
  assert.deepEqual(s.control.arrived, []);
});

test('KBOX-73 bound spares: listed inactive while recorded active becomes recorded inactive when P1 holds (it is activated at use)', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'DF01', { status: 'inactive' });
  await sweep(s);
  assert.deepEqual(stateOf(s, keyref, spare.seq), ['held', 'inactive']);
  assert.deepEqual(deadAudits(s), []);
});

test('KBOX-73 bound spares: listed inactive while recorded active, without P1, makes the spare dead inactive_outside', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  const spare = addBound(s, keyref, 'DF02', { status: 'inactive' });
  await sweep(s);
  assert.deepEqual([spareOf(s, keyref, spare.seq).status, spareOf(s, keyref, spare.seq).deadCode], ['dead', 'inactive_outside']);
  assert.deepEqual(deadAudits(s), [{ seq: spare.seq, code: 'inactive_outside' }]);
});

test('KBOX-73 bound spares: a settling or claimed spare is skipped whatever the listing says, and a spare claimed between the listing and the write is left unchanged', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  const at = s.w.clock.now() + 60 * DAY;
  const claimed = addBound(s, keyref, 'DG01', { status: 'expired' });
  assert.ok(s.w.rotation.spares.claim(keyref, 'run_x', HOUR) !== undefined);
  const settling = addBound(s, keyref, 'DG02', { status: 'expired' });
  assert.equal(s.w.rotation.spares.transition(keyref, settling.seq, { status: 'held' }, { status: 'settling' }), true);
  const racing = addBound(s, keyref, 'DG03', { status: 'expired' });
  for (const id of ['pk_DG01', 'pk_DG02', 'pk_DG03']) relist(s, id, { expiresAt: at });
  duringListing(s, () => assert.ok(s.w.rotation.spares.claim(keyref, 'run_y', HOUR) !== undefined, 'the take claims the one usable spare while the check waits'));
  const before = [claimed, settling, racing].map((x) => spareOf(s, keyref, x.seq));
  await sweep(s);
  const after = [claimed, settling, racing].map((x) => spareOf(s, keyref, x.seq));
  assert.deepEqual([after[0], after[1]], [before[0], before[1]], 'claimed and settling: untouched');
  assert.deepEqual([after[2]?.status, after[2]?.runId, after[2]?.expiresAt, after[2]?.deadCode], ['claimed', 'run_y', null, null], 'the spare the take claimed meanwhile is the take\'s, with no expiry written and no death');
  assert.deepEqual(deadAudits(s), []);
});

test('KBOX-73 bound spares: a dead bound spare gets its expiry refreshed and is not killed again, whatever the listing says', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  const spare = addBound(s, keyref, 'DH01', { status: 'expired' });
  assert.equal(s.w.rotation.spares.transition(keyref, spare.seq, { status: 'held' }, { status: 'dead', code: 'verifier_rejected' }), true);
  const at = s.w.clock.now() + 30 * DAY;
  relist(s, 'pk_DH01', { expiresAt: at });
  await sweep(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.deadCode, row.expiresAt], ['dead', 'verifier_rejected', at]);
  assert.deepEqual(deadAudits(s), []);
});

test('KBOX-73 bound spares: an incomplete listing changes nothing: no row, no audit row, no notice, whatever absence it seems to show', async (t) => {
  const { s, keyref } = await armed(t);
  const gone = addBound(s, keyref, 'DI01');
  s.control.keys.delete('pk_DI01');
  const moved = addBound(s, keyref, 'DI02');
  relist(s, 'pk_DI02', { expiresAt: s.w.clock.now() + 50 * DAY });
  const unknown = addBound(s, keyref, 'DI03', { status: 'inactive' });
  recordState(s, unknown, 'unknown');
  plant(s, 'DI04');
  const loose = addSpare(s, keyref, 'DI04', { bound: false });
  const rows = [gone, moved, unknown, loose].map((x) => spareOf(s, keyref, x.seq));
  const auditsBefore = s.w.parts.audit.read(0).entries.length;
  s.control.listIncomplete();
  await sweep(s);
  assert.deepEqual([gone, moved, unknown, loose].map((x) => spareOf(s, keyref, x.seq)), rows);
  assert.equal(s.w.parts.audit.read(0).entries.length, auditsBefore);
  assert.equal(s.control.listings, 1, 'it did ask');
  assert.deepEqual(['spare_dead', 'spare_switched_on'].map((code) => notices(s.w, code)), [0, 0]);
});

test('KBOX-73 bound spares: only an entry with spares and a unique master is read: with no master, or two, nothing is listed and nothing changes', async (t) => {
  for (const mode of ['none', 'ambiguous'] as const) {
    const { s, keyref } = await armed(t);
    const spare = addBound(s, keyref, 'DJ01', { status: 'expired' });
    s.master.mode = mode;
    const before = spareOf(s, keyref, spare.seq);
    await sweep(s);
    assert.equal(s.control.listings, 0, mode);
    assert.deepEqual(spareOf(s, keyref, spare.seq), before, mode);
  }
});

test('KBOX-73 bound spares: a master the box cannot read is a failure of the check, audited pool_check_failed for the key; nothing is written and the sweep ends', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'DJ02', { status: 'expired' });
  s.master.mode = 'unreadable';
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
  assert.deepEqual(failures(s), [{ run_id: 'pool', code: 'pool_check_failed' }]);
});

test('KBOX-73 the check reads only keys that have a pool: a key that is no longer admin is not listed for', async (t) => {
  const s = await spareWorld(t, { proven: ALL_SIX });
  const keyref = seedKey(s.w, { name: 'LOW', class: 'ordinary' });
  const spare = addBound(s, keyref, 'DK01', { status: 'expired' });
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.equal(s.control.listings, 0);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
});

// --- the rebind -----------------------------------------------------------------------------------------------------------------------

/** A platform key and a spare held unbound for it: the value fits the key's hint. */
function loose(s: SpareWorld, keyref: string, tag: string) {
  plant(s, tag);
  return addSpare(s, keyref, tag, { bound: false });
}

test('KBOX-73 rebind: a held unbound spare with exactly one match that passes the two-way check is bound once bindsWith is proven, with the listed expiry, audited spare.bound; the next settle job may then make it inactive', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EA01');
  const at = s.w.clock.now() + 120 * DAY;
  relist(s, 'pk_EA01', { expiresAt: at });
  await sweep(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.platformKeyId, row.expiresAt, row.platformState], ['held', 'pk_EA01', at, 'active']);
  assert.deepEqual(audited(s.w, 'spare.bound').map((e) => e.detail), [{ seq: spare.seq }]);
  assert.deepEqual(s.control.arrived, [], 'the check itself makes no status call');
  await settleByTick(s);
  assert.deepEqual(stateOf(s, keyref, spare.seq), ['held', 'inactive']);
  assert.deepEqual(s.control.calls.map((c) => `${c.to} ${c.id}`), ['inactive pk_EA01']);
});

test('KBOX-73 rebind: a short expiry binds the spare all the same; the usable test skips it afterwards', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  const spare = loose(s, keyref, 'EA02');
  relist(s, 'pk_EA02', { expiresAt: s.w.clock.now() + HOUR });
  await sweep(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.platformKeyId, row.expiresAt], ['pk_EA02', s.w.clock.now() + HOUR]);
  assert.equal(s.w.rotation.spares.claim(keyref, 'run_x', HOUR), undefined, 'a spare expiring inside the grace and margin is no spare to take');
});

test('KBOX-73 rebind: a key named kbox_ leaves the spare unbound and unchanged', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EB01');
  relist(s, 'pk_EB01', { name: 'kbox_intent_1' });
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
});

test('KBOX-73 rebind: two listed keys that fit the value leave the spare unbound and unchanged', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EB02');
  s.control.keys.set('pk_EB02b', { id: 'pk_EB02b', name: 'a twin', hint: hintOf('EB02'), status: 'active', expiresAt: null });
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
});

test('KBOX-73 rebind: no listed key fits the value: the spare stays unbound and unchanged', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EB03');
  relist(s, 'pk_EB03', { hint: 'sk-ant-api03...ZZZZ' });
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
});

test('KBOX-73 rebind: a reverse match (another value the vault holds fits the same hint) leaves both spares unbound and unchanged', async (t) => {
  const { s, keyref } = await armed(t);
  const first = loose(s, keyref, 'EB04');
  const twin = s.w.rotation.spares.insert({ keyref, value: Buffer.from(app('EB04', 'y')), pasteId: 'apr_spares' });
  s.verifier.owner.set(app('EB04', 'y'), 'pk_EB04');
  const before = [first, twin].map((x) => spareOf(s, keyref, x.seq));
  await sweep(s);
  assert.deepEqual([first, twin].map((x) => spareOf(s, keyref, x.seq)), before);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
});

test('KBOX-73 rebind: a spare whose own file is the only value that fits is not a reverse match of itself', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EB05');
  // Another key's generation and spare files are held too, and fit nothing.
  const other = seedKey(s.w, { name: 'OTHER', class: 'admin' });
  addBound(s, other, 'EB06');
  await sweep(s);
  assert.equal(spareOf(s, keyref, spare.seq).platformKeyId, 'pk_EB05');
});

test('KBOX-73 rebind: a platform key id a live spare already holds is refused by the unique live-id index: the spare stays unbound and unchanged', async (t) => {
  const { s, keyref } = await armed(t);
  // A spare bound to pk_EB07 whose value does not fit its hint (a wrong binding the reverse check cannot see), then one that does.
  plant(s, 'EB07');
  s.w.rotation.spares.insert({ keyref, value: Buffer.from(app('OLDX')), pasteId: 'apr_spares', platformKeyId: 'pk_EB07' });
  s.verifier.owner.set(app('OLDX'), 'pk_EB07');
  const spare = s.w.rotation.spares.insert({ keyref, value: Buffer.from(app('EB07')), pasteId: 'apr_spares' });
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
  assert.deepEqual(failures(s), [], 'the refusal is an answer, not a failure of the check: no failure row');
});

test('KBOX-73 rebind: a spare that is not held (claimed) is never rebound, and a spare that is bound already is never bound to the other key its value fits', async (t) => {
  const { s, keyref } = await armed(t);
  const claimed = loose(s, keyref, 'EC01');
  assert.ok(s.w.rotation.spares.claim(keyref, 'run_x', HOUR) !== undefined);
  // Bound to pk_EC02, whose hint no longer fits its value, while another listed key (pk_EC03) does: a rebind would move it.
  const bound = addBound(s, keyref, 'EC02');
  relist(s, 'pk_EC02', { hint: 'sk-ant-api03...ZZZZ' });
  s.control.keys.set('pk_EC03', { id: 'pk_EC03', name: 'the other', hint: hintOf('EC02'), status: 'active', expiresAt: null });
  const before = [claimed, bound].map((x) => spareOf(s, keyref, x.seq));
  await sweep(s);
  assert.deepEqual([claimed, bound].map((x) => spareOf(s, keyref, x.seq)), before);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
});

test('KBOX-73 rebind: a spare claimed by a take between the listing and the write stays the take\'s: nothing is bound, no audit row', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EC04');
  duringListing(s, () => assert.equal(s.w.rotation.spares.transition(keyref, spare.seq, { status: 'held' }, { status: 'claimed', runId: 'run_r' }), true));
  await sweep(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.runId, row.platformKeyId], ['claimed', 'run_r', null]);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
});

test('KBOX-73 rebind: a spare bound by someone else between the listing and the write keeps that binding: the rebind overwrites nothing and writes no audit row', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EC05');
  duringListing(s, () => assert.equal(s.w.rotation.spares.rebind(keyref, spare.seq, { platformKeyId: 'pk_RACE', platformState: 'active', expiresAt: null }), 'bound'));
  await sweep(s);
  assert.equal(spareOf(s, keyref, spare.seq).platformKeyId, 'pk_RACE');
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
});

test('KBOX-73 rebind: a spare whose state a settle job changed between the listing and the write is left for the next sweep, not bound over it', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EC06');
  duringListing(s, () => assert.equal(s.w.rotation.spares.setPlatformState(keyref, spare.seq, { status: 'held' }, 'unknown'), true));
  await sweep(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.platformKeyId, row.platformState], [null, 'unknown']);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
  await sweep(s);
  assert.equal(spareOf(s, keyref, spare.seq).platformKeyId, 'pk_EC06', 'the next sweep reads the new row and binds it');
});

test('KBOX-73 rebind: a value file the vault cannot read (another key\'s spare) fails the two-way check: the spare stays unbound and unchanged', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EC07');
  const other = seedKey(s.w, { name: 'OTHER', class: 'admin' });
  const unreadable = addBound(s, other, 'EC08');
  chmodSync(join(s.w.stateDir, 'vault', ...spareRef(other).split('/'), String(unreadable.seq)), 0o000);
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
});

test('KBOX-73 rebind: a generation file of another key (not a spare file) that fits the same hint is a reverse match: the spare stays unbound and unchanged', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = loose(s, keyref, 'EC09');
  const other = seedKey(s.w, { name: 'OTHER', class: 'admin' });
  s.w.parts.vault.put(other, 2, Buffer.from(app('EC09', 'g')));
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
});

test('KBOX-73 rebind: a spare whose binding settle step 4 undid is never bound again, over several sweeps and ticks, and no status call is made on its key again', async (t) => {
  const { s, keyref } = await armed(t);
  // The value belongs to pk_REAL, a key in use (its hint fits nothing); pk_EQ01's hint fits the value, so the box binds the wrong key.
  plant(s, 'EQ01');
  s.control.keys.set('pk_REAL', { id: 'pk_REAL', name: 'in use', hint: 'sk-ant-api03...ZZZZ', status: 'active', expiresAt: null });
  s.verifier.owner.set(app('EQ01'), 'pk_REAL');
  const spare = addSpare(s, keyref, 'EQ01');
  await settleByTick(s);
  const undone = spareOf(s, keyref, spare.seq);
  assert.deepEqual([undone.status, undone.platformKeyId, undone.expiresAt], ['held', null, null], 'step 4 gave the binding up');
  assert.equal(undone.bindUndoneAt, s.w.clock.now(), 'and the row says when');
  const calls = s.control.calls.length;
  for (let day = 0; day < 3; day += 1) {
    s.w.clock.advance(DAY);
    await sweep(s);
    await settleByTick(s);
    assert.equal(spareOf(s, keyref, spare.seq).platformKeyId, null, `sweep ${day + 1}`);
  }
  assert.deepEqual(audited(s.w, 'spare.bound'), []);
  assert.equal(s.control.calls.length, calls, 'pk_EQ01 is not switched off again');
  assert.equal(notices(s.w, 'spare_bind_undone'), 1, 'one notice, not one a day');
});

test('KBOX-73 rebind: while any bindsWith probe is UNVERIFIED no listing call is made for an unbound spare, and nothing changes', async (t) => {
  const { probes } = await spareWorld(t);
  assert.equal(probes.bindsWith.length, 3);
  for (const open of probes.bindsWith) {
    const { s, keyref } = await armed(t, (p) => p.holdsInactive.filter((id) => id !== open));
    const spare = loose(s, keyref, 'ED01');
    const before = spareOf(s, keyref, spare.seq);
    await sweep(s);
    assert.equal(s.control.listings, 0, open);
    assert.deepEqual(spareOf(s, keyref, spare.seq), before, open);
  }
});

test('KBOX-73 rebind: with no unique master (none, two) no listing is made and the spare stays unbound', async (t) => {
  for (const mode of ['none', 'ambiguous'] as const) {
    const { s, keyref } = await armed(t);
    const spare = loose(s, keyref, 'ED02');
    s.master.mode = mode;
    const before = spareOf(s, keyref, spare.seq);
    await sweep(s);
    assert.equal(s.control.listings, 0, mode);
    assert.deepEqual(spareOf(s, keyref, spare.seq), before, mode);
  }
});

// --- live spares ----------------------------------------------------------------------------------------------------------------------

/** A Stripe admin key with `n` unbound spares (Stripe has no spare control and no inactive state: they are live). */
function stripeSpares(s: SpareWorld, name: string, n: number): { keyref: string; seqs: readonly number[] } {
  const keyref = seedKey(s.w, { name, platform: STRIPE, class: 'admin' });
  const seqs = Array.from({ length: n }, (_, i) => s.w.rotation.spares.insert({ keyref, value: Buffer.from(restricted(`S${name.slice(0, 2)}${i}`)), pasteId: 'apr_spares' }).seq);
  return { keyref, seqs };
}

test('KBOX-73 live spares: the verifier rejecting a Stripe spare makes it dead verifier_rejected, audited, with one spare_dead notice; the verifier accepting it changes nothing', async (t) => {
  const s = await spareWorld(t, { proven: ALL_SIX });
  const { keyref, seqs } = stripeSpares(s, 'PAY', 2);
  s.stripeVerifier.script.push('rejected', 'ok');
  await sweep(s);
  assert.deepEqual([spareOf(s, keyref, seqs[0] ?? 0).status, spareOf(s, keyref, seqs[0] ?? 0).deadCode], ['dead', 'verifier_rejected']);
  assert.equal(spareOf(s, keyref, seqs[1] ?? 0).status, 'held');
  assert.deepEqual(deadAudits(s), [{ seq: seqs[0], code: 'verifier_rejected' }]);
  assert.equal(notices(s.w, 'spare_dead'), 1);
});

test('KBOX-73 live spares: an unreachable verifier (or one that throws) changes nothing and sends no notice', async (t) => {
  const s = await spareWorld(t, { proven: ALL_SIX });
  const { keyref, seqs } = stripeSpares(s, 'PAY', 2);
  s.stripeVerifier.script.push('unreachable', 'throw');
  const before = seqs.map((q) => spareOf(s, keyref, q));
  await sweep(s);
  assert.deepEqual(seqs.map((q) => spareOf(s, keyref, q)), before);
  assert.deepEqual(deadAudits(s), []);
  assert.equal(notices(s.w, 'spare_dead'), 0);
});

test('KBOX-73 live spares: at most one spare_dead notice per sweep, however many spares and keys die', async (t) => {
  const s = await spareWorld(t, { proven: ALL_SIX });
  const first = stripeSpares(s, 'PAY', 2);
  const second = stripeSpares(s, 'SHOP', 1);
  s.stripeVerifier.script.push('rejected', 'rejected', 'rejected');
  await sweep(s);
  assert.equal(deadAudits(s).length, 3, 'all three died');
  assert.equal(spareOf(s, second.keyref, second.seqs[0] ?? 0).status, 'dead');
  assert.equal(spareOf(s, first.keyref, first.seqs[1] ?? 0).status, 'dead');
  assert.equal(notices(s.w, 'spare_dead'), 1);
});

test('KBOX-73 live spares: an Anthropic spare that is unbound, or bound on an entry without inactive storage, is verified; one waiting for the settle job (P1 holds) or recorded inactive is not', async (t) => {
  // Unbound, with every probe proven: verified (the value's own key is inactive at the platform, so the verifier rejects it).
  const full = await armed(t);
  const unbound = loose(full.s, full.keyref, 'FA01');
  relist(full.s, 'pk_FA01', { hint: 'sk-ant-api03...ZZZZ', status: 'inactive' });
  const waiting = addBound(full.s, full.keyref, 'FA02');
  await sweep(full.s);
  assert.equal(spareOf(full.s, full.keyref, unbound.seq).status, 'dead');
  assert.deepEqual(full.s.verifier.seen, [app('FA01')], 'the bound spare of an entry with inactive storage is not asked');
  assert.equal(spareOf(full.s, full.keyref, waiting.seq).status, 'held');
  // Bound, inactive storage off: verified; a recorded inactive one is not (it would be rejected, and it is only waiting).
  const off = await armed(t, BINDS_ONLY);
  const live = addBound(off.s, off.keyref, 'FB01');
  const parked = addBound(off.s, off.keyref, 'FB02', { status: 'inactive' });
  recordState(off.s, parked, 'inactive');
  off.s.verifier.script.push('rejected');
  await sweep(off.s);
  assert.deepEqual([spareOf(off.s, off.keyref, live.seq).status, spareOf(off.s, off.keyref, live.seq).deadCode], ['dead', 'verifier_rejected']);
  assert.deepEqual(stateOf(off.s, off.keyref, parked.seq), ['held', 'inactive']);
  assert.deepEqual(off.s.verifier.seen, [app('FB01')]);
});

// --- one job: never doubled, never in front of another ---------------------------------------------------------------------------------

test('KBOX-73 the check starts after the start-up reconcile and after each daily reconcile, never before', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  addBound(s, keyref, 'GA01');
  const stop = s.w.rotation.run();
  t.after(stop);
  await s.w.rotation.idle();
  assert.equal(s.control.listings, 1, 'one sweep at start');
  s.w.clock.advance(DAY - 1);
  await s.w.rotation.idle();
  assert.equal(s.control.listings, 1, 'none before the daily reconcile');
  s.w.clock.advance(1);
  await s.w.rotation.idle();
  assert.equal(s.control.listings, 2, 'one after the daily reconcile');
});

test('KBOX-73 a listing that never answers holds back the next daily reconcile no more than it is doubled: the sweep is joined, and reconcile runs on time', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  addBound(s, keyref, 'GB01');
  // A second platform whose reconcile shows when it runs (an orphan notice), as the proof watch's test does.
  seedRetiredKey(s.w, { platform: 'fake', project: 'shop', name: 'K' }, 'value-of-fake-key');
  await s.w.platform.issuer.issue({ scope: {}, at: {} }, 'kbox_stray_1', s.w.platform.master());
  hangListing(s);
  const stop = s.w.rotation.run();
  t.after(stop);
  await waitUntil(() => notices(s.w, 'orphan_key') === 1 && s.control.listings === 1, 'the start-up reconcile, then the sweep');
  await s.w.platform.issuer.issue({ scope: {}, at: {} }, 'kbox_stray_2', s.w.platform.master());
  s.w.clock.advance(DAY);
  await waitUntil(() => notices(s.w, 'orphan_key') === 2, 'the daily reconcile, on time');
  await settle();
  assert.equal(s.control.listings, 1, 'the sweep that never answered is the one sweep');
});

test('KBOX-73 stop() ends the check: a later run makes no listing', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  addBound(s, keyref, 'GC01');
  s.w.rotation.daily.stop();
  await sweep(s);
  assert.equal(s.control.listings, 0);
});

test('KBOX-73 a sweep still running is joined, not doubled: two runs, one listing', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  addBound(s, keyref, 'GD01');
  const first = sweep(s);
  const second = sweep(s);
  await Promise.all([first, second]);
  assert.equal(s.control.listings, 1);
});

// --- the rulings of the review: writes compare on what was read ------------------------------------------------------------------------

test('KBOX-73 a settle job that made a spare inactive between the listing and the write has its state kept: the stale listing does not overwrite it, and the next tick does not kill the spare', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'DM01');
  recordState(s, spare, 'unknown');
  const { spares } = s.w.rotation;
  duringListing(s, () => {
    // What the settle job's steps leave: inactive at the platform and in the row, the spare held again.
    relist(s, 'pk_DM01', { status: 'inactive' });
    assert.equal(spares.transition(keyref, spare.seq, { status: 'held' }, { status: 'settling' }), true);
    assert.equal(spares.setPlatformState(keyref, spare.seq, { status: 'settling' }, 'inactive'), true);
    assert.equal(spares.transition(keyref, spare.seq, { status: 'settling' }, { status: 'held' }), true);
  });
  await sweep(s);
  assert.deepEqual(stateOf(s, keyref, spare.seq), ['held', 'inactive'], 'as the job wrote it');
  await settleByTick(s);
  assert.deepEqual(stateOf(s, keyref, spare.seq), ['held', 'inactive'], 'and not killed by step 0 of the next job');
  assert.deepEqual(deadAudits(s), []);
});

test('KBOX-73 a take that activated a spare and returned it between the listing and the write leaves the row as the take wrote it, with no false spare_switched_on', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'DM02');
  recordState(s, spare, 'inactive');
  const { spares } = s.w.rotation;
  duringListing(s, () => {
    assert.equal(spares.claim(keyref, 'run_t', HOUR)?.seq, spare.seq);
    assert.equal(spares.setPlatformState(keyref, spare.seq, { status: 'claimed', runId: 'run_t' }, 'active'), true);
    assert.equal(spares.transition(keyref, spare.seq, { status: 'claimed', runId: 'run_t' }, { status: 'held' }), true);
  });
  await sweep(s);
  await finish(s);
  assert.deepEqual(stateOf(s, keyref, spare.seq), ['held', 'active']);
  assert.equal(notices(s.w, 'spare_switched_on'), 0);
  assert.deepEqual(s.control.arrived, [], 'no job was asked for');
});

test('KBOX-73 a binding that settle step 4 undid between the listing and the write is not given the listed expiry of the id it no longer has', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'DM03');
  relist(s, 'pk_DM03', { expiresAt: s.w.clock.now() + 30 * DAY });
  duringListing(s, () => assert.equal(s.w.rotation.spares.unbind(keyref, spare.seq, 'pk_DM03'), true));
  await sweep(s);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.platformKeyId, row.expiresAt], ['held', null, null], 'an unbound spare has no expiry: the listed one of its old id is not written');
});

test('KBOX-73 the verifier\'s verdict on a live spare whose state changed while it was asked is not written: the spare is not killed, no notice', async (t) => {
  const s = await spareWorld(t, { proven: ALL_SIX });
  const { keyref, seqs } = stripeSpares(s, 'PAY', 1);
  const seq = seqs[0] ?? 0;
  s.stripeVerifier.script.push(() => {
    assert.equal(s.w.rotation.spares.setPlatformState(keyref, seq, { status: 'held' }, 'unknown'), true);
    return 'rejected';
  });
  await sweep(s);
  assert.deepEqual(stateOf(s, keyref, seq), ['held', 'unknown']);
  assert.deepEqual(deadAudits(s), []);
  assert.equal(notices(s.w, 'spare_dead'), 0);
});

// --- the rulings of the review: an outside mark lasts until its inactive call ---------------------------------------------------------

test('KBOX-73 an outside mark survives the end of a job that did not reach the spare: the later job that switches it off audits outside: true', async (t) => {
  const { s, keyref } = await armed(t);
  plant(s, 'DN01');
  const outside = addSpare(s, keyref, 'DN01', { platformState: 'inactive' });
  const other = addBound(s, keyref, 'DN02');
  await sweep(s);
  // The job the check asked for has not begun. The take claims the outside spare, so the job works on the other one only and ends.
  assert.equal(s.w.rotation.spares.transition(keyref, outside.seq, { status: 'held' }, { status: 'claimed', runId: 'run_n' }), true);
  await finish(s);
  assert.deepEqual(s.control.calls.map((c) => `${c.to} ${c.id}`), ['inactive pk_DN02']);
  assert.equal(s.w.rotation.spares.transition(keyref, outside.seq, { status: 'claimed', runId: 'run_n' }, { status: 'held' }), true);
  await settleByTick(s);
  assert.deepEqual(
    audited(s.w, 'spare.state_set').map((e) => `${e.detail['seq']} ${e.detail['to']} ${e.detail['outside']}`),
    [`${other.seq} inactive false`, `${outside.seq} inactive true`],
  );
});

test('KBOX-73 an outside mark is consumed by the inactive call it was for: the next time the job switches the same spare off, the audit row says outside: false', async (t) => {
  const { s, keyref } = await armed(t);
  plant(s, 'DN04');
  const spare = addSpare(s, keyref, 'DN04', { platformState: 'inactive' });
  await sweep(s);
  await finish(s);
  // The take used the spare and returned it active: it is switched off once more, by the job on its own account.
  relist(s, 'pk_DN04', { status: 'active' });
  assert.equal(s.w.rotation.spares.setPlatformState(keyref, spare.seq, { status: 'held' }, 'active'), true);
  await settleByTick(s);
  assert.deepEqual(
    audited(s.w, 'spare.state_set').map((e) => `${e.detail['to']} ${e.detail['outside']}`),
    ['inactive true', 'inactive false'],
  );
});

test('KBOX-73 an outside mark survives a check with no job to ask for: the next job that switches the spare off audits outside: true', async (t) => {
  const { s, keyref } = await armed(t);
  plant(s, 'DN03');
  const outside = addSpare(s, keyref, 'DN03', { platformState: 'inactive' });
  // The master goes away once the listing is read, so no job qualifies when the check asks for one.
  duringListing(s, () => {
    s.master.mode = 'none';
  });
  await sweep(s);
  assert.equal(s.control.arrived.length, 0);
  s.master.mode = 'one';
  await settleByTick(s);
  assert.deepEqual(
    audited(s.w, 'spare.state_set').map((e) => `${e.detail['seq']} ${e.detail['to']} ${e.detail['outside']}`),
    [`${outside.seq} inactive true`],
  );
});

// --- the rulings of the review: one spare's failure stops only that spare -----------------------------------------------------------

test('KBOX-73 one bound spare whose write throws is audited pool_check_failed and the key\'s other spares are still checked', async (t) => {
  const { s, keyref } = await armed(t);
  const first = addBound(s, keyref, 'DO01', { status: 'expired' });
  const second = addBound(s, keyref, 'DO02', { status: 'archived' });
  failAudit(s, 'spare.dead');
  await sweep(s);
  assert.deepEqual([spareOf(s, keyref, first.seq).status, spareOf(s, keyref, second.seq).status], ['dead', 'dead']);
  assert.deepEqual(deadAudits(s), [{ seq: second.seq, code: 'archived' }]);
  assert.deepEqual(failures(s), [{ run_id: 'pool', code: 'pool_check_failed' }]);
});

test('KBOX-73 one rebind candidate whose audit throws is audited pool_check_failed and the key\'s other candidates are still rebound', async (t) => {
  const { s, keyref } = await armed(t);
  const first = loose(s, keyref, 'DO03');
  const second = loose(s, keyref, 'DO04');
  failAudit(s, 'spare.bound');
  await sweep(s);
  assert.deepEqual([first, second].map((x) => spareOf(s, keyref, x.seq).platformKeyId), ['pk_DO03', 'pk_DO04']);
  assert.deepEqual(audited(s.w, 'spare.bound').map((e) => e.detail), [{ seq: second.seq }]);
  assert.deepEqual(failures(s), [{ run_id: 'pool', code: 'pool_check_failed' }]);
});

test('KBOX-73 a live spare\'s death whose audit row throws is counted first: its spare_dead notice is still sent', async (t) => {
  const s = await spareWorld(t, { proven: ALL_SIX });
  const { keyref, seqs } = stripeSpares(s, 'PAY', 1);
  s.stripeVerifier.script.push('rejected');
  failAudit(s, 'spare.dead');
  await sweep(s);
  assert.deepEqual(seqs.map((q) => spareOf(s, keyref, q).status), ['dead']);
  assert.equal(notices(s.w, 'spare_dead'), 1);
  assert.deepEqual(failures(s), [{ run_id: 'pool', code: 'pool_check_failed' }]);
});

// --- the rulings of the review: the sweep's edges ------------------------------------------------------------------------------------

test('KBOX-73 stop() while the sweep waits on the listing: no spare is written afterwards, and no later key is checked', async (t) => {
  const { s, keyref } = await armed(t);
  const first = addBound(s, keyref, 'DP01', { status: 'expired' });
  const second = addBound(s, keyref, 'DP02', { status: 'expired' });
  const other = seedKey(s.w, { name: 'OTHER', class: 'admin' });
  const third = addBound(s, other, 'DP03', { status: 'expired' });
  const before = [first, second].map((x) => spareOf(s, keyref, x.seq));
  duringListing(s, () => s.w.rotation.daily.stop());
  await sweep(s);
  assert.deepEqual([first, second].map((x) => spareOf(s, keyref, x.seq)), before);
  assert.equal(spareOf(s, other, third.seq).status, 'held');
  assert.deepEqual(deadAudits(s), []);
});

test('KBOX-73 a key being deleted is skipped: nothing is listed for it and nothing changes, while another key is checked', async (t) => {
  const { s, keyref } = await armed(t);
  const spare = addBound(s, keyref, 'DQ01', { status: 'expired' });
  s.w.parts.db.exec(`INSERT INTO key_deletions (approval_id, keyref, platform, run_id, opened_at) VALUES ('apr_deleting', '${keyref}', 'anthropic', 'run_deleting', ${s.w.clock.now()})`);
  const before = spareOf(s, keyref, spare.seq);
  await sweep(s);
  assert.equal(s.control.listings, 0);
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
  const other = seedKey(s.w, { name: 'OTHER', class: 'admin' });
  const checked = addBound(s, other, 'DQ02', { status: 'expired' });
  await sweep(s);
  assert.equal(spareOf(s, other, checked.seq).deadCode, 'expired', 'control: a key not being deleted is checked');
  assert.deepEqual(spareOf(s, keyref, spare.seq), before);
});

test('KBOX-73 the next daily run after one whose listing failed does its work: the failed sweep is audited and does not stand for the next', async (t) => {
  const { s, keyref } = await armed(t, BINDS_ONLY);
  const spare = addBound(s, keyref, 'DR01');
  const at = s.w.clock.now() + 60 * DAY;
  relist(s, 'pk_DR01', { expiresAt: at });
  const real = s.control.listAll.bind(s.control);
  let failing = true;
  s.control.listAll = (master) => {
    if (!failing) return real(master);
    failing = false;
    return Promise.reject(new Error('the platform failed'));
  };
  const stop = s.w.rotation.run();
  t.after(stop);
  await s.w.rotation.idle();
  assert.deepEqual(failures(s), [{ run_id: 'pool', code: 'pool_check_failed' }]);
  assert.equal(spareOf(s, keyref, spare.seq).expiresAt, null, 'the failed sweep wrote nothing');
  s.w.clock.advance(DAY);
  await s.w.rotation.idle();
  assert.equal(spareOf(s, keyref, spare.seq).expiresAt, at, 'the next daily run listed and wrote the expiry');
});

// --- no value anywhere ----------------------------------------------------------------------------------------------------------------

test('KBOX-73 no audit row, event or journal line of the daily check holds a spare value or the master', async (t) => {
  const { s, keyref } = await armed(t);
  addBound(s, keyref, 'HA01', { status: 'expired' });
  loose(s, keyref, 'HA02');
  const stripe = stripeSpares(s, 'PAY', 1);
  s.stripeVerifier.script.push('rejected');
  s.master.mode = 'one';
  await sweep(s);
  s.master.mode = 'unreadable';
  addBound(s, keyref, 'HA03');
  await sweep(s);
  const everything = JSON.stringify([s.w.parts.audit.read(0).entries, s.w.parts.events.after(0), s.w.journal]);
  for (const secret of [app('HA01'), app('HA02'), app('HA03'), restricted('SPA0'), Buffer.from(s.w.platform.masterBytes).toString('utf8')]) assert.equal(everything.includes(secret), false);
  assert.ok(audited(s.w, 'spare.dead').length > 0 && audited(s.w, 'spare.bound').length > 0 && failures(s).length > 0, 'the run did write the rows this test looks through');
  assert.equal(spareOf(s, stripe.keyref, stripe.seqs[0] ?? 0).status, 'dead');
});
