// KBOX-73 (revision 6, unit spare-upkeep): low water, the tick's sweep (lost, the leftover file of a proven spare, key_gone) and the proof of
// dead spares. Real core (`openRotation`), the real file vault, the real Anthropic entry with its verifier and spare control replaced by the in-memory
// platform of `test/fakes/spare-inactive-platform.ts`, a TimedClock for every wait. The daily pool check and the rebind (unit spare-daily) are not here.
// Values are synthetic (`kbox-test` filler); no assertion reads a value out of an audit row or an event.
import assert from 'node:assert/strict';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { REGISTRY } from '../src/platforms/registry.ts';
import type { Vault } from '../src/ports/vault.ts';
import { LOW_WATER, LOW_WATER_GAP_MS, SPARE_MARGIN_MS, spareRef } from '../src/pure/spares.ts';
import { createDeletionStore } from '../src/shell/deletion-store.ts';
import { PROOF_GAP_MS } from '../src/shell/proof-watch.ts';
import { createRotationStore } from '../src/shell/rotation-store.ts';
import { createSpareUpkeep } from '../src/shell/spare-upkeep.ts';
import { createSpareStore, liveSpareRows } from '../src/shell/spare-store.ts';
import type { Spare } from '../src/shell/spare-store.ts';
import type { FakeSpareKeyStatus } from './fakes/anthropic-keys-admin.ts';
import { lendWorld, scanHits } from './support/lend-world.ts';
import { ANTHROPIC, HOUR, STRIPE, addBound, addSpare, app, audited, filesOf, notices, openTask, plant, seedKey, send, spareOf, spareWorld } from './support/spare-pool-world.ts';
import type { SpareWorld } from './support/spare-pool-world.ts';

const DAY = 24 * HOUR;
const ADD_SPARES = 'add_spares';

/** A world with one admin key of the Anthropic entry as shipped (no probe proven: no settle job, so no timer stands on the clock). */
async function pool(t: Parameters<typeof spareWorld>[0]): Promise<{ s: SpareWorld; keyref: string }> {
  const s = await spareWorld(t);
  return { s, keyref: seedKey(s.w, { name: 'APP', class: 'admin' }) };
}

const tick = (s: SpareWorld): void => s.w.rotation.tick();
/** The production dependencies of the upkeep, with a guard that records the subject of each part that threw. */
const upkeepDeps = (s: SpareWorld, faults: string[], vault: Pick<Vault, 'generations' | 'retire'> = s.w.parts.vault): Parameters<typeof createSpareUpkeep>[0] => ({
  store: s.w.rotation.store,
  spares: s.w.rotation.spares,
  vault,
  paste: s.w.rotation.paste,
  refusal: () => undefined,
  clock: s.w.clock,
  audit: s.w.parts.audit,
  events: s.w.parts.events,
  guard: (subject, work) => {
    try {
      work();
    } catch {
      // As the tick's own guard does: the fault is audited against the subject, with a fixed code.
      s.w.parts.audit.append({ action: 'rotation.drive_failed', subject, at: s.w.clock.now(), detail: { run_id: 'tick', code: 'tick_failed' } });
      faults.push(subject);
    }
  },
});
/** A check that throws as a store failing would. */
const failing = (): never => {
  throw new Error('the store failed');
};
const asks = (s: SpareWorld): number => s.w.parts.events.after(0).filter((e) => e.kind === 'approval.opened' && e.data['approval_kind'] === ADD_SPARES).length;
const pushes = (s: SpareWorld): number => s.w.push.sent.filter((m) => m.kind === ADD_SPARES).length;
const pending = (s: SpareWorld, keyref: string): boolean => s.w.rotation.paste.hasPending(`${ADD_SPARES}:${keyref}`);

// --- low water ---------------------------------------------------------------------------------------------------------------------------

test('KBOX-73 low water: a key with one spare left gets exactly one add_spares task and one push, and a second tick opens none', async (t) => {
  const { s, keyref } = await pool(t);
  addSpare(s, keyref, 'LW01');
  tick(s);
  assert.equal(pending(s, keyref), true);
  assert.equal(asks(s), 1);
  assert.equal(pushes(s), 1);
  tick(s);
  tick(s);
  assert.equal(asks(s), 1, 'a pending task of the key stands for the ask: not opened again, not taken over');
  assert.equal(pushes(s), 1);
  assert.equal(notices(s.w, 'spare_lost') + notices(s.w, 'spare_dead') + notices(s.w, 'spare_key_gone'), 0, 'low water adds no notice');
  assert.equal(s.w.parts.events.after(0).filter((e) => e.kind === 'box.notice').length, 0);
});

test('KBOX-73 low water: LOW_WATER spares left is enough (two held, or one held and one settling), one held and one claimed is not', async (t) => {
  assert.equal(LOW_WATER, 2);
  const a = await pool(t);
  addSpare(a.s, a.keyref, 'LW11');
  addSpare(a.s, a.keyref, 'LW12');
  tick(a.s);
  assert.equal(asks(a.s), 0, 'two held');
  const b = await pool(t);
  addSpare(b.s, b.keyref, 'LW13');
  const settling = addSpare(b.s, b.keyref, 'LW14');
  assert.equal(b.s.w.rotation.spares.transition(b.keyref, settling.seq, { status: 'held' }, { status: 'settling' }), true);
  tick(b.s);
  assert.equal(asks(b.s), 0, 'one held and one settling count');
  const c = await pool(t);
  addSpare(c.s, c.keyref, 'LW15');
  assert.ok(c.s.w.rotation.spares.claim(c.keyref, 'run_x', HOUR) !== undefined);
  addSpare(c.s, c.keyref, 'LW16');
  tick(c.s);
  assert.equal(asks(c.s), 1, 'a claimed spare is not in the count: one held is below the water mark');
});

test('KBOX-73 low water: none within 30 days of the box\'s own ask, one more than 30 days after it (the boundary is exclusive)', async (t) => {
  assert.equal(LOW_WATER_GAP_MS, 30 * DAY);
  const { s, keyref } = await pool(t);
  addSpare(s, keyref, 'LW21');
  tick(s);
  assert.equal(asks(s), 1);
  s.w.clock.advance(15 * DAY);
  tick(s);
  assert.equal(pending(s, keyref), false, 'the task expired unanswered after 14 days');
  assert.equal(asks(s), 1, '15 days after the ask');
  s.w.clock.advance(15 * DAY);
  tick(s);
  assert.equal(asks(s), 1, 'exactly 30 days after the ask is not more than 30 days');
  s.w.clock.advance(1);
  tick(s);
  assert.equal(asks(s), 2, 'one millisecond more than 30 days');
  assert.equal(pushes(s), 2, 'a new task, a new push');
});

test('KBOX-73 low water: a pending add_spares task opened by an agent stands for the ask, whoever opened it: nothing is opened and the task is not taken over', async (t) => {
  const { s, keyref } = await pool(t);
  addSpare(s, keyref, 'LW31');
  await openTask(s.w, keyref);
  assert.equal(asks(s), 1);
  assert.equal(pushes(s), 1);
  tick(s);
  tick(s);
  assert.equal(asks(s), 1, 'no takeover: a takeover appends its own approval.opened');
  assert.equal(pushes(s), 1);
  s.w.clock.advance(15 * DAY);
  tick(s);
  assert.equal(asks(s), 2, 'the agent\'s task expired and the box never opened one: the ask is due');
});

test('KBOX-73 low water: counts the spares usable at the next due date, so one expiring before its turn does not count (the edge is the usable test\'s)', async (t) => {
  const { s, keyref } = await pool(t);
  // The key's next due date as KBOX-52 gives it unstaggered: the day it was rotated plus its 90 days (the seeded key has no expiry of its own).
  const due = s.w.clock.now() + 90 * DAY;
  const edge = due + HOUR + SPARE_MARGIN_MS;
  addSpare(s, keyref, 'LW41');
  addSpare(s, keyref, 'LW42', { expiresAt: edge });
  tick(s);
  assert.equal(asks(s), 1, 'the second spare expires at the due date plus grace plus margin: not usable at its turn, though usable now');
  const other = await pool(t);
  addSpare(other.s, other.keyref, 'LW43');
  addSpare(other.s, other.keyref, 'LW44', { expiresAt: other.s.w.clock.now() + 90 * DAY + HOUR + SPARE_MARGIN_MS + 1 });
  tick(other.s);
  assert.equal(asks(other.s), 0, 'one millisecond later it is usable at its turn: two usable');
});

test('KBOX-73 low water: a key that never had a spare is never asked, and one that had (all dead or proven now) is', async (t) => {
  const { s, keyref } = await pool(t);
  for (let day = 0; day < 40; day += 1) {
    tick(s);
    s.w.clock.advance(DAY);
  }
  assert.equal(asks(s), 0, 'no spare row ever');
  const gone = addSpare(s, keyref, 'LW51');
  assert.equal(s.w.rotation.spares.transition(keyref, gone.seq, { status: 'held' }, { status: 'dead', code: 'expired' }), true);
  tick(s);
  assert.equal(asks(s), 1, 'it has had a spare, and none is left');
});

test('KBOX-73 low water: only a key that can have a pool is asked (not a master key, not a key no verifier applies to): the refusals POST /api/spares gives', async (t) => {
  const master = await pool(t);
  const masterRef = seedKey(master.s.w, { name: 'MAS', class: 'master' });
  addSpare(master.s, masterRef, 'LW61');
  tick(master.s);
  assert.equal(asks(master.s), 0, 'pool_class: a master key never has a pool');
  const bare = await pool(t);
  addSpare(bare.s, bare.keyref, 'LW62');
  bare.s.verifier.applies = false;
  tick(bare.s);
  assert.equal(asks(bare.s), 0, 'no_verifier: the ask would be refused as POST /api/spares refuses it');
});

test('KBOX-73 low water: a Stripe admin key with one spare is asked like an Anthropic one (the pool is not the Anthropic entry\'s)', async (t) => {
  const s = await spareWorld(t);
  const keyref = seedKey(s.w, { name: 'APP', class: 'admin', platform: STRIPE });
  s.w.rotation.spares.insert({ keyref, value: Buffer.from(`rk_live_kbox${'S'.repeat(30)}LW71`), pasteId: 'apr_spares' });
  tick(s);
  assert.equal(pending(s, keyref), true);
  assert.equal(asks(s), 1);
});

test('KBOX-73 low water: a box task the owner answered done within 30 days blocks the next ask: the gap counts from the box\'s own ask, whatever became of it', async (t) => {
  const { s, keyref } = await pool(t);
  addSpare(s, keyref, 'LW91');
  tick(s);
  const opened = s.w.parts.events.after(0).filter((e) => e.kind === 'approval.opened' && e.data['approval_kind'] === ADD_SPARES);
  assert.equal(opened.length, 1);
  const answered = await send(s.w, String(opened[0]?.data['approval_id']), { finished: true });
  assert.equal(answered.status, 200, answered.body);
  assert.equal(pending(s, keyref), false, 'the task is answered, not pending');
  s.w.clock.advance(20 * DAY);
  tick(s);
  assert.equal(asks(s), 1, '20 days after the ask: the answered task still stands for it');
  s.w.clock.advance(10 * DAY);
  tick(s);
  assert.equal(asks(s), 1, 'exactly 30 days after the ask');
  s.w.clock.advance(1);
  tick(s);
  assert.equal(asks(s), 2, 'one millisecond more than 30 days');
});

test('KBOX-73 low water: a key being deleted is skipped, and so is a key that is not paste-source (the box issues its values)', async (t) => {
  const deleting = await pool(t);
  addSpare(deleting.s, deleting.keyref, 'LW95');
  createDeletionStore(deleting.s.w.parts.db, deleting.s.w.clock, deleting.s.w.parts.hub).open({ approvalId: 'apr_del', keyref: deleting.keyref, platform: ANTHROPIC, runId: 'run_del', gen: 1, intentName: 'intent-del' });
  tick(deleting.s);
  assert.equal(asks(deleting.s), 0, 'key_deleting: the ask would be refused as POST /api/spares refuses it');
  const issued = await spareWorld(t);
  const ref = seedKey(issued.w, { name: 'APP', class: 'admin', platform: 'fake' });
  addSpare(issued, ref, 'LW96');
  tick(issued);
  assert.equal(asks(issued), 0, 'no_pool: a key the box makes itself has no pool');
});

test('KBOX-73 low water: a key whose check throws is reported with the key as subject and the next key is still asked (each key in its own guard)', async (t) => {
  const s = await spareWorld(t);
  const first = seedKey(s.w, { name: 'AAA', class: 'admin' });
  const second = seedKey(s.w, { name: 'BBB', class: 'admin' });
  addSpare(s, first, 'LW81');
  addSpare(s, second, 'LW82');
  const faults: string[] = [];
  const upkeep = createSpareUpkeep({ ...upkeepDeps(s, faults), refusal: (keyref) => (keyref === first ? failing() : undefined) });
  upkeep.lowWater();
  assert.deepEqual(faults, [first]);
  assert.equal(pending(s, first), false);
  assert.equal(pending(s, second), true);
});

// --- the tick's sweep: lost, the proven leftover, key_gone ---------------------------------------------------------------------------------

test('KBOX-73 sweep lost: a held or claimed row with no file becomes dead lost with one spare_lost notice per sweep; a row with a file, a settling row and a dead row are left', async (t) => {
  const { s, keyref } = await pool(t);
  const { spares } = s.w.rotation;
  const heldA = addSpare(s, keyref, 'LO01');
  const heldB = addSpare(s, keyref, 'LO02');
  const fine = addSpare(s, keyref, 'LO03');
  const settling = addSpare(s, keyref, 'LO04');
  const dead = addSpare(s, keyref, 'LO05');
  assert.equal(spares.transition(keyref, settling.seq, { status: 'held' }, { status: 'settling' }), true);
  assert.equal(spares.transition(keyref, dead.seq, { status: 'held' }, { status: 'dead', code: 'refused' }), true);
  const claimed = addSpare(s, keyref, 'LO06');
  assert.equal(spares.transition(keyref, claimed.seq, { status: 'held' }, { status: 'claimed', runId: 'run_x' }), true);
  for (const row of [heldA, heldB, settling, dead, claimed]) s.w.parts.vault.retire(spareRef(keyref), row.seq);
  tick(s);
  const codes = [heldA, heldB, fine, settling, dead, claimed].map((r) => [spareOf(s, keyref, r.seq).status, spareOf(s, keyref, r.seq).deadCode]);
  assert.deepEqual(codes, [['dead', 'lost'], ['dead', 'lost'], ['held', null], ['settling', null], ['dead', 'refused'], ['dead', 'lost']]);
  assert.equal(notices(s.w, 'spare_lost'), 1, 'three rows, one notice');
  assert.deepEqual(audited(s.w, 'spare.dead').map((e) => e.detail), [heldA, heldB, claimed].map((r) => ({ seq: r.seq, code: 'lost' })));
  tick(s);
  assert.equal(notices(s.w, 'spare_lost'), 1, 'idempotent: a row already dead is not seen again');
  assert.deepEqual(filesOf(s.w, keyref), [fine.seq], 'the files the vault held are untouched');
});

test('KBOX-73 sweep lost: a vault that cannot list one key\'s files leaves that key to the next sweep and does not stop the others', async (t) => {
  const { s, keyref } = await pool(t);
  const other = seedKey(s.w, { name: 'OTHR', class: 'admin' });
  const bad = addSpare(s, keyref, 'LO11');
  const ok = addSpare(s, other, 'LO12');
  s.w.parts.vault.retire(spareRef(keyref), bad.seq);
  s.w.parts.vault.retire(spareRef(other), ok.seq);
  const faults: string[] = [];
  const vault = {
    retire: (ref: string, gen: number): void => s.w.parts.vault.retire(ref, gen),
    generations: (ref: string): readonly number[] => {
      if (ref === spareRef(keyref)) throw new Error('the directory cannot be read');
      return s.w.parts.vault.generations(ref);
    },
  };
  createSpareUpkeep(upkeepDeps(s, faults, vault)).markLost();
  assert.deepEqual(faults, [keyref], 'the fault is reported with the key as its subject');
  assert.equal(spareOf(s, keyref, bad.seq).status, 'held', 'not marked on a listing that failed: the file may be there');
  assert.equal(spareOf(s, other, ok.seq).deadCode, 'lost');
});

test('KBOX-73 sweep proven leftover: the file of a proven row is deleted by the next tick (a crash between the proof\'s transaction and its delete); a dead row\'s file stays', async (t) => {
  const { s, keyref } = await pool(t);
  const { spares } = s.w.rotation;
  const proven = addSpare(s, keyref, 'PR01');
  const alsoProven = addSpare(s, keyref, 'PR02');
  const dead = addSpare(s, keyref, 'PR03');
  for (const row of [proven, alsoProven, dead]) assert.equal(spares.transition(keyref, row.seq, { status: 'held' }, { status: 'dead', code: 'expired' }), true);
  for (const row of [proven, alsoProven]) assert.equal(spares.transition(keyref, row.seq, { status: 'dead' }, { status: 'proven' }), true);
  assert.deepEqual(filesOf(s.w, keyref), [proven.seq, alsoProven.seq, dead.seq]);
  tick(s);
  assert.deepEqual(filesOf(s.w, keyref), [dead.seq], 'only the dead row keeps its file: the relay scanner watches it');
  tick(s);
  assert.deepEqual(filesOf(s.w, keyref), [dead.seq], 'idempotent');
  assert.equal(spareOf(s, keyref, proven.seq).status, 'proven');
  assert.equal(notices(s.w, 'spare_lost'), 0, 'a proven row with no file is nothing to notice');
});

test('KBOX-73 sweep key_gone: a live row of a key that no longer exists becomes dead key_gone with one notice per sweep, its file stays and stays in the scanner\'s set', async (t) => {
  const { s } = await pool(t);
  const gone = `${ANTHROPIC}/shop/GONE`;
  const { spares } = s.w.rotation;
  assert.equal(s.w.rotation.store.key(gone), undefined);
  const held = addSpare(s, gone, 'KG01');
  const settling = addSpare(s, gone, 'KG02');
  const claimed = addSpare(s, gone, 'KG03');
  const dead = addSpare(s, gone, 'KG04');
  const proven = addSpare(s, gone, 'KG05');
  assert.equal(spares.transition(gone, settling.seq, { status: 'held' }, { status: 'settling' }), true);
  assert.equal(spares.transition(gone, claimed.seq, { status: 'held' }, { status: 'claimed', runId: 'run_x' }), true);
  assert.equal(spares.transition(gone, dead.seq, { status: 'held' }, { status: 'dead', code: 'expired' }), true);
  assert.equal(spares.transition(gone, proven.seq, { status: 'held' }, { status: 'dead', code: 'expired' }), true);
  assert.equal(spares.transition(gone, proven.seq, { status: 'dead' }, { status: 'proven' }), true);
  tick(s);
  const states = [held, settling, claimed, dead, proven].map((r) => [spareOf(s, gone, r.seq).status, spareOf(s, gone, r.seq).deadCode]);
  assert.deepEqual(states, [['dead', 'key_gone'], ['dead', 'key_gone'], ['dead', 'key_gone'], ['dead', 'expired'], ['proven', 'expired']]);
  assert.equal(notices(s.w, 'spare_key_gone'), 1, 'three rows, one notice');
  assert.deepEqual(filesOf(s.w, gone), [held.seq, settling.seq, claimed.seq, dead.seq], 'the files of the marked rows stay (the proven row\'s leftover is the sweep\'s other part)');
  const watched = liveSpareRows(s.w.parts.db).filter((r) => r.keyref === gone).map((r) => r.seq);
  assert.deepEqual(watched, [held.seq, settling.seq, claimed.seq, dead.seq], 'the relay scanner\'s held set keeps every non-proven row, key or no key');
  tick(s);
  assert.equal(notices(s.w, 'spare_key_gone'), 1, 'idempotent');
  assert.deepEqual(audited(s.w, 'spare.dead').map((e) => e.detail['code']), ['key_gone', 'key_gone', 'key_gone']);
});

test('KBOX-73 sweep key_gone: a row of a key that exists is left alone', async (t) => {
  const { s, keyref } = await pool(t);
  const row = addSpare(s, keyref, 'KG11');
  addSpare(s, keyref, 'KG12');
  tick(s);
  assert.equal(spareOf(s, keyref, row.seq).status, 'held');
  assert.equal(notices(s.w, 'spare_key_gone'), 0);
});


// --- proof ---------------------------------------------------------------------------------------------------------------------------

/**
 * A world whose Anthropic entry is a fixture that declares revoked evidence (no shipped entry does): a 401 from the value's own read call means
 * revoked, and its probe is proven. The platform answers 401 for a value whose key is not active, or that no key owns.
 */
async function proofPool(t: Parameters<typeof spareWorld>[0]): Promise<{ s: SpareWorld; keyref: string }> {
  const s = await spareWorld(t, {
    entry: (entry, fakes) => ({
      ...entry,
      revokedEvidence: { verifier: { statuses: [401], probe: 'anthropic.revoked-key-answer' } },
      unverified: entry.unverified.filter((p) => p !== 'anthropic.revoked-key-answer'),
      verifier: {
        ...fakes.verifier.verifier,
        answerStatus: async (key) => {
          const text = await key.use((bytes) => Promise.resolve(Buffer.from(bytes).toString('utf8')));
          fakes.verifier.seen.push(text);
          const id = fakes.verifier.owner.get(text);
          return id !== undefined && fakes.control.keys.get(id)?.status === 'active' ? 200 : 401;
        },
      },
    }),
  });
  return { s, keyref: seedKey(s.w, { name: 'APP', class: 'admin' }) };
}

/** One sweep with its first half run: the sweep is returned wrapped (an async return would adopt it and wait out the gap that only the clock can pass). */
async function firstHalf(s: SpareWorld): Promise<{ readonly sweep: Promise<void> }> {
  const sweep = s.w.rotation.watch.run();
  await s.w.rotation.watch.idle();
  return { sweep };
}

const die = (s: SpareWorld, keyref: string, seq: number, code: 'expired' | 'duplicate' = 'expired'): void => {
  assert.equal(s.w.rotation.spares.transition(keyref, seq, { status: 'held' }, { status: 'dead', code }), true);
};

test('KBOX-73 proof, the real entries declare no revoked evidence: a dead spare is ended again every sweep, never asked, never proven over 30 days, and keeps its file', async (t) => {
  assert.deepEqual(REGISTRY.filter((e) => e.revokedEvidence !== undefined).map((e) => e.id), [], 'the premise: no shipped entry declares revoked evidence');
  const { s, keyref } = await pool(t);
  const spare = addBound(s, keyref, 'PF01');
  die(s, keyref, spare.seq);
  const asked = s.verifier.seen.length;
  for (let day = 1; day <= 30; day += 1) {
    s.w.clock.advance(DAY);
    // A sweep that proved something once would wait on its 60 s gap: the clock passes it, so such a sweep ends and the asserts below see what it did.
    const { sweep } = await firstHalf(s);
    s.w.clock.advance(PROOF_GAP_MS);
    await sweep;
    assert.equal(s.control.arrived.length, day, 'ended again (set inactive) on each sweep');
  }
  assert.equal(spareOf(s, keyref, spare.seq).status, 'dead');
  assert.deepEqual(filesOf(s.w, keyref), [spare.seq]);
  assert.equal(s.verifier.seen.length, asked, 'no evidence to ask');
  assert.deepEqual(audited(s.w, 'spare.proven'), []);
});

test('KBOX-73 proof, a fixture entry that declares proven evidence: ended, two verdicts at least 60 s apart, then proven in one write, its file deleted and spare.proven audited', async (t) => {
  const { s, keyref } = await proofPool(t);
  const spare = addBound(s, keyref, 'PF11');
  const value = app('PF11');
  die(s, keyref, spare.seq);
  const { sweep } = await firstHalf(s);
  assert.deepEqual(s.control.arrived, [{ id: 'pk_PF11', to: 'inactive' }], 'ended again where the box can');
  assert.equal(spareOf(s, keyref, spare.seq).status, 'dead', 'one verdict proves nothing');
  s.w.clock.advance(PROOF_GAP_MS - 1);
  await new Promise<void>((resolve) => setImmediate(resolve));
  assert.equal(spareOf(s, keyref, spare.seq).status, 'dead', '1 ms before the gap ends');
  s.w.clock.advance(1);
  await sweep;
  assert.equal(s.control.arrived.length, 1, 'the second verdict makes no end call');
  assert.equal(spareOf(s, keyref, spare.seq).status, 'proven');
  assert.deepEqual(filesOf(s.w, keyref), []);
  assert.deepEqual(audited(s.w, 'spare.proven').map((e) => e.detail), [{ seq: spare.seq }]);
  const everything = JSON.stringify([s.w.parts.audit.read(0).entries, s.w.parts.events.after(0)]);
  assert.equal(everything.includes(value), false, 'no value in an audit row or an event');
});

test('KBOX-73 proof: a verdict proven once and then refused leaves the spare dead with its file; it is not proven by a stop either', async (t) => {
  const { s, keyref } = await proofPool(t);
  const spare = addBound(s, keyref, 'PF21');
  die(s, keyref, spare.seq);
  let { sweep } = await firstHalf(s);
  s.control.keys.set('pk_PF21', { id: 'pk_PF21', name: 'back', hint: 'x', status: 'active', expiresAt: null });
  s.w.clock.advance(PROOF_GAP_MS);
  await sweep;
  assert.equal(spareOf(s, keyref, spare.seq).status, 'dead', 'the second verdict said live');
  assert.deepEqual(filesOf(s.w, keyref), [spare.seq]);
  s.control.keys.delete('pk_PF21');
  ({ sweep } = await firstHalf(s));
  s.w.rotation.watch.stop();
  await sweep;
  assert.equal(spareOf(s, keyref, spare.seq).status, 'dead', 'stop() ends a sweep waiting on its gap, retiring nothing');
});

test('KBOX-73 proof: an unbound dead spare is proven by the verifier path with no end call, and one whose value still works is not', async (t) => {
  const { s, keyref } = await proofPool(t);
  const gone = addSpare(s, keyref, 'PF31', { bound: false });
  const live = addSpare(s, keyref, 'PF32', { bound: false });
  s.verifier.owner.set(app('PF32'), 'pk_PF32');
  s.control.keys.set('pk_PF32', { id: 'pk_PF32', name: 'live', hint: 'x', status: 'active', expiresAt: null });
  die(s, keyref, gone.seq);
  die(s, keyref, live.seq);
  const { sweep } = await firstHalf(s);
  s.w.clock.advance(PROOF_GAP_MS);
  await sweep;
  assert.deepEqual(s.control.arrived, [], 'no status call on an unbound spare');
  assert.equal(spareOf(s, keyref, gone.seq).status, 'proven');
  assert.equal(spareOf(s, keyref, live.seq).status, 'dead');
  assert.deepEqual(filesOf(s.w, keyref), [live.seq]);
});

test('KBOX-73 proof: a dead spare whose value is the key\'s own current value (duplicate) is never set inactive: that would end the key in use', async (t) => {
  const { s, keyref } = await proofPool(t);
  // A duplicate is a spare whose value is one the box already holds: here the key's own current value (seedKey's, for the key named APP).
  const value = app('CAPP', 'c');
  s.control.keys.set('pk_PF41', { id: 'pk_PF41', name: 'same', hint: 'x', status: 'active', expiresAt: null });
  s.verifier.owner.set(value, 'pk_PF41');
  const same = s.w.rotation.spares.insert({ keyref, value: Buffer.from(value), pasteId: 'apr_spares', platformKeyId: 'pk_PF41' });
  die(s, keyref, same.seq, 'duplicate');
  const { sweep } = await firstHalf(s);
  s.w.clock.advance(PROOF_GAP_MS);
  await sweep;
  assert.deepEqual(s.control.arrived, [], 'no end call for a duplicate');
});

test('KBOX-73 proof: the spare of a key that no longer exists (key_gone) is never settled, evidence or not: it stays held and watched', async (t) => {
  const { s } = await proofPool(t);
  const gone = `${ANTHROPIC}/shop/GONE`;
  const spare = addSpare(s, gone, 'PF51', { bound: false });
  tick(s);
  assert.equal(spareOf(s, gone, spare.seq).deadCode, 'key_gone');
  const { sweep } = await firstHalf(s);
  s.w.clock.advance(PROOF_GAP_MS);
  await sweep;
  assert.equal(spareOf(s, gone, spare.seq).status, 'dead');
  assert.deepEqual(filesOf(s.w, gone), [spare.seq]);
  assert.deepEqual(audited(s.w, 'rotation.drive_failed'), [], 'skipped, not failed: no watch_failed row');
});

test('KBOX-73 proof: a dead spare with no file is not settled (nothing to prove it with, nothing to delete)', async (t) => {
  const { s, keyref } = await proofPool(t);
  const spare = addBound(s, keyref, 'PF61');
  die(s, keyref, spare.seq);
  s.w.parts.vault.retire(spareRef(keyref), spare.seq);
  const { sweep } = await firstHalf(s);
  s.w.clock.advance(PROOF_GAP_MS);
  await sweep;
  assert.equal(spareOf(s, keyref, spare.seq).status, 'dead');
  assert.deepEqual(s.control.arrived, []);
});

test('KBOX-73 proof: a live spare is never touched by the watch', async (t) => {
  const { s, keyref } = await proofPool(t);
  const spare = addBound(s, keyref, 'PF71');
  await s.w.rotation.watch.run();
  assert.deepEqual(s.control.arrived, []);
  assert.equal(spareOf(s, keyref, spare.seq).status, 'held');
});

// --- KBOX-73 rulings at the spare-upkeep review (2026-12-23) -----------------------------------------------------------------------------

/** A bound spare of `keyref` holding `value` (any text), made dead; the platform key `id` is planted in `status` and the verifier knows the value as it. */
function deadHolding(s: SpareWorld, keyref: string, id: string, value: string, status: FakeSpareKeyStatus = 'active'): Spare {
  s.control.keys.set(id, { id, name: `spare ${id}`, hint: 'x', status, expiresAt: null });
  s.verifier.owner.set(value, id);
  const spare = s.w.rotation.spares.insert({ keyref, value: Buffer.from(value), pasteId: 'apr_spares', platformKeyId: id });
  die(s, keyref, spare.seq);
  return spare;
}

/** One whole sweep: the first half, the gap passed, the second half. Answers whether the sweep resolved (it rejects when a throw is the sweep's own). */
async function sweepOnce(s: SpareWorld): Promise<'resolved' | 'rejected'> {
  const settled = s.w.rotation.watch.run().then(
    () => 'resolved' as const,
    () => 'rejected' as const,
  );
  await s.w.rotation.watch.idle();
  s.w.clock.advance(PROOF_GAP_MS);
  return settled;
}

const failedWatches = (s: SpareWorld): readonly string[] => audited(s.w, 'rotation.drive_failed').map((e) => `${e.ref}:${String(e.detail['code'])}`);
const vaultRoot = (s: SpareWorld): string => join(s.w.stateDir, 'vault');

test('KBOX-73 proof never ends a key in use: a dead spare holding the current value of its own key, or of another key, or a generation file of one, gets no end call', async (t) => {
  const { s, keyref } = await proofPool(t);
  const other = seedKey(s.w, { name: 'OTHR', class: 'admin' });
  s.w.rotation.store.putGen({ keyref: other, gen: 2, status: 'grace', platformKeyId: null, location: {} });
  const graceValue = app('GRC2', 'g');
  s.w.parts.vault.put(other, 2, Buffer.from(graceValue));
  s.verifier.owner.set(graceValue, 'pk_GRC2');
  s.control.keys.set('pk_GRC2', { id: 'pk_GRC2', name: 'grace', hint: 'x', status: 'active', expiresAt: null });
  const ownCurrent = deadHolding(s, keyref, 'pk_OWN1', app('CAPP', 'c'));
  const otherCurrent = deadHolding(s, keyref, 'pk_OTH1', app('COTH', 'c'));
  const otherGrace = deadHolding(s, keyref, 'pk_GRC2', graceValue);
  const unique = deadHolding(s, keyref, 'pk_UNI1', app('UNI1'));
  assert.equal(await sweepOnce(s), 'resolved');
  assert.deepEqual(s.control.arrived, [{ id: 'pk_UNI1', to: 'inactive' }], 'only the spare no stored key holds is ended');
  for (const spare of [ownCurrent, otherCurrent, otherGrace]) assert.deepEqual([spareOf(s, keyref, spare.seq).status, filesOf(s.w, keyref).includes(spare.seq)], ['dead', true]);
  assert.equal(spareOf(s, keyref, unique.seq).status, 'proven', 'the control: the ended spare is proven by its two verdicts as before');
});

test('KBOX-73 proof never ends a key in use: a value file that cannot be read is no reason to end anything: no end call, and the end is made again once it reads', async (t) => {
  const { s, keyref } = await proofPool(t);
  const other = seedKey(s.w, { name: 'OTHR', class: 'admin' });
  deadHolding(s, keyref, 'pk_UNI2', app('UNI2'));
  // The other key's generation directory is a file: the vault cannot list it, so no one can say its values differ from the spare's.
  rmSync(join(vaultRoot(s), other), { recursive: true });
  writeFileSync(join(vaultRoot(s), other), '');
  assert.equal(await sweepOnce(s), 'resolved');
  assert.deepEqual(s.control.arrived, [], 'unreadable: no end call');
  rmSync(join(vaultRoot(s), other));
  s.w.parts.vault.put(other, 1, Buffer.from(app('COTH', 'c')));
  assert.equal(await sweepOnce(s), 'resolved');
  assert.deepEqual(s.control.arrived, [{ id: 'pk_UNI2', to: 'inactive' }], 'readable: ended');
});

test('KBOX-73 proof: the end call on a dead spare is audited as the answer comes (spare.state_set, outside false), done and absent alike, and decides nothing', async (t) => {
  const { s, keyref } = await proofPool(t);
  const done = deadHolding(s, keyref, 'pk_ANS1', app('ANS1'));
  const absent = addSpare(s, keyref, 'ANS2');
  die(s, keyref, absent.seq);
  assert.equal(await sweepOnce(s), 'resolved');
  const rows = audited(s.w, 'spare.state_set');
  assert.deepEqual(
    rows.map((e) => [e.ref, e.detail]),
    [
      [keyref, { seq: done.seq, to: 'inactive', outcome: 'done', outside: false }],
      [keyref, { seq: absent.seq, to: 'inactive', outcome: 'absent', outside: false }],
    ],
  );
  assert.equal(spareOf(s, keyref, absent.seq).status, 'proven', 'an absent platform key answers revoked: the answer decided nothing, the evidence did');
});

test('KBOX-73 proof: the spare of a key that no longer exists, whose keyref is added again, stays held and watched: never ended, never proven', async (t) => {
  const { s } = await proofPool(t);
  const keyref = `${ANTHROPIC}/shop/GONE`;
  const spare = s.w.rotation.spares.insert({ keyref, value: Buffer.from(app('KG21')), pasteId: 'apr_spares', platformKeyId: 'pk_KG21' });
  s.control.keys.set('pk_KG21', { id: 'pk_KG21', name: 'gone', hint: 'x', status: 'archived', expiresAt: null });
  s.verifier.owner.set(app('KG21'), 'pk_KG21');
  tick(s);
  assert.equal(spareOf(s, keyref, spare.seq).deadCode, 'key_gone');
  seedKey(s.w, { name: 'GONE', class: 'admin' });
  assert.equal(await sweepOnce(s), 'resolved');
  assert.deepEqual(s.control.arrived, [], 'never ended');
  assert.equal(spareOf(s, keyref, spare.seq).status, 'dead', 'never proven, though the evidence says revoked');
  assert.deepEqual(filesOf(s.w, keyref), [spare.seq]);
  assert.deepEqual(audited(s.w, 'spare.proven'), []);
  assert.deepEqual(failedWatches(s), [], 'skipped, not failed');
});

test('KBOX-73 proof: one key\'s spare directory that cannot be listed stops only that key: the other key\'s spare and a lingering generation are still proven, and the fault is reported against the key', async (t) => {
  const { s, keyref } = await proofPool(t);
  const other = seedKey(s.w, { name: 'OTHR', class: 'admin' });
  const lingering = seedKey(s.w, { name: 'LING', class: 'admin' });
  s.w.rotation.store.putGen({ keyref: lingering, gen: 2, status: 'grace', platformKeyId: null, location: {} });
  s.w.parts.vault.put(lingering, 2, Buffer.from(app('LIN2', 'l')));
  const blocked = addBound(s, keyref, 'PK01');
  const fine = addBound(s, other, 'PK02');
  die(s, keyref, blocked.seq);
  die(s, other, fine.seq);
  rmSync(join(vaultRoot(s), 'spares', keyref), { recursive: true });
  mkdirSync(join(vaultRoot(s), 'spares', ANTHROPIC, 'shop'), { recursive: true });
  writeFileSync(join(vaultRoot(s), 'spares', keyref), '');
  assert.equal(await sweepOnce(s), 'resolved', 'a throw of one key does not reject the sweep');
  assert.equal(spareOf(s, other, fine.seq).status, 'proven', 'the other key\'s spare');
  assert.equal(s.w.rotation.store.gens(lingering).find((g) => g.gen === 2)?.status, 'retired', 'the generation');
  assert.equal(spareOf(s, keyref, blocked.seq).status, 'dead');
  assert.deepEqual(failedWatches(s), [`${keyref}:watch_failed`]);
});

test('KBOX-73 proof: a spare of a key under an open deletion is skipped (the deletion proves its own spares): no end call, no verdict, no proof', async (t) => {
  const { s, keyref } = await proofPool(t);
  const spare = addBound(s, keyref, 'DL01', { status: 'archived' });
  createDeletionStore(s.w.parts.db, s.w.clock, s.w.parts.hub).open({ approvalId: 'apr_del', keyref, platform: ANTHROPIC, runId: 'run_del', gen: 1, intentName: 'intent-del' });
  assert.equal(spareOf(s, keyref, spare.seq).deadCode, 'key_deleting', 'the open made it dead');
  assert.equal(await sweepOnce(s), 'resolved');
  assert.deepEqual(s.control.arrived, []);
  assert.equal(spareOf(s, keyref, spare.seq).status, 'dead', 'the evidence says revoked, and still the watch leaves it to the deletion');
  assert.deepEqual(filesOf(s.w, keyref), [spare.seq]);
  assert.deepEqual(audited(s.w, 'spare.proven'), []);
});

test('KBOX-73 proof: a row that leaves dead between the two verdicts is neither proven nor deleted again, and the second verdict asks no evidence of it (it reads the row afresh)', async (t) => {
  const { s, keyref } = await proofPool(t);
  const kept = addBound(s, keyref, 'RR01');
  const deleted = addBound(s, keyref, 'RR02');
  die(s, keyref, kept.seq);
  die(s, keyref, deleted.seq);
  const { sweep } = await firstHalf(s);
  const asked = s.verifier.seen.length;
  assert.ok(asked >= 2, 'the first verdicts asked the evidence of both');
  // The deletion's own step proves a spare (`retireBatch`, KBOX-74) and deletes its file after the transaction: here between the watch's two verdicts,
  // once with the file still there (the crash between the two, which the sweep finishes) and once with it gone.
  for (const spare of [kept, deleted]) assert.equal(s.w.rotation.spares.transition(keyref, spare.seq, { status: 'dead' }, { status: 'proven' }), true);
  s.w.parts.vault.retire(spareRef(keyref), deleted.seq);
  s.w.clock.advance(PROOF_GAP_MS);
  await sweep;
  assert.equal(s.verifier.seen.length, asked, 'no second verdict for a row that is no longer dead');
  assert.deepEqual(audited(s.w, 'spare.proven'), [], 'the watch proved nothing: both rows had left dead');
  assert.deepEqual(filesOf(s.w, keyref), [kept.seq], 'and deleted nothing: the leftover file of a proven row is the tick\'s sweep to delete');
  assert.deepEqual(failedWatches(s), []);
});

test('KBOX-73 sweep key_gone: the relay itself withholds a key_gone spare\'s value, through lendWorld\'s spares option (the scanner reads rows, not keys)', async (t) => {
  const holder: { db?: DatabaseSync } = {};
  const w = await lendWorld(t, undefined, {
    spares: () => {
      if (holder.db === undefined) throw new Error('the world is not made yet');
      return liveSpareRows(holder.db);
    },
  });
  holder.db = w.core.db;
  w.addKey({ keyref: 'poolkey001', value: Buffer.from('CurrentValueOnlyCoreHolds0123456789abcd'), grants: ['laptop'] });
  const pass = w.enrol('laptop');
  const spares = createSpareStore(w.core.db, w.clock, w.core.vault);
  const text = 'SpareGoneKeyValueOnlyCoreHolds0123456789abcdef';
  const row = spares.insert({ keyref: 'gonekey001', value: Buffer.from(text), pasteId: 'apr_spares' });
  assert.equal(await scanHits(w, pass, 'poolkey001', text), true, 'held, withheld');
  const unwanted = (): never => {
    throw new Error('not part of this sweep');
  };
  createSpareUpkeep({
    store: createRotationStore(w.core.db, w.clock, w.core.hub),
    spares,
    vault: w.core.vault,
    paste: { hasPending: unwanted, lastBoxOpenedAt: unwanted, open: unwanted },
    refusal: unwanted,
    clock: w.clock,
    audit: w.core.audit,
    events: w.core.events,
    guard: (_subject, work) => work(),
  }).markKeyGone();
  assert.equal(spares.get('gonekey001', row.seq)?.deadCode, 'key_gone');
  assert.equal(await scanHits(w, pass, 'poolkey001', text), true, 'key_gone, still withheld');
  assert.equal(await scanHits(w, pass, 'poolkey001', 'SpareNeverStoredValueNobodyHolds0123456789ab'), false, 'control: a value the box does not hold passes');
});
