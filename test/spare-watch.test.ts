// KBOX-70, KBOX-14 (spare-watch): the relay scanner holds every spare value the box holds, whatever its status and whether or not its key
// still exists, until the file is deleted; the share file lists no spare file (revision 8). Rows change through spare-store's own writes.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { DatabaseSync } from 'node:sqlite';
import type { KeyShape } from '../src/ports/types.ts';
import { buildShare } from '../src/pure/share-build.ts';
import { spareRef } from '../src/pure/spares.ts';
import { hashToken } from '../src/pure/tokens.ts';
import { createMetaShareSource } from '../src/shell/share-source.ts';
import { createSpareStore, liveSpareRows } from '../src/shell/spare-store.ts';
import type { SpareStore } from '../src/shell/spare-store.ts';
import { bytesOf, seededRandom } from './kit/index.ts';
import { lendWorld } from './support/lend-world.ts';
import type { LendWorld } from './support/lend-world.ts';

const KEY = 'poolkey001';
const GONE = 'gonekey001';
const CURRENT = 'CurrentValueOnlyCoreHolds0123456789abcd';
const value = (label: string): string => `Spare${label}ValueOnlyCoreHolds0123456789abcdef`;

interface World {
  readonly w: LendWorld;
  readonly pass: string;
  readonly spares: SpareStore;
}

/** A pool key with a current value, a pass granted it, and the production reader of spare rows wired as the scanner's `spares`. */
async function world(t: TestContext): Promise<World> {
  const holder: { db?: DatabaseSync } = {};
  const w = await lendWorld(t, undefined, {
    spares: () => {
      if (holder.db === undefined) throw new Error('the world is not made yet');
      return liveSpareRows(holder.db);
    },
  });
  holder.db = w.core.db;
  w.addKey({ keyref: KEY, value: Buffer.from(CURRENT), grants: ['laptop'] });
  return { w, pass: w.enrol('laptop'), spares: createSpareStore(w.core.db, w.clock, w.core.vault) };
}

async function cut(w: LendWorld, pass: string, text: string): Promise<boolean> {
  const opened = await w.client.scan({ op: 'scan', token_hash: hashToken(pass), keyref: KEY });
  assert.ok(opened.ok);
  try {
    const step = await opened.session.feed(Buffer.from(`{"echo":"${text}"}`));
    return step.kind === 'hit' || (await opened.session.end()).kind === 'hit';
  } finally {
    opened.session.close();
  }
}

const insert = (spares: SpareStore, keyref: string, text: string, pasteId = `paste-${text.slice(5, 9)}`): number => spares.insert({ keyref, value: Buffer.from(text), pasteId }).seq;

test('KBOX-70 the relay withholds a planted raw and base64 copy of a held, a settling, a claimed, a taken-not-cleaned and a dead spare', async (t) => {
  const { w, pass, spares } = await world(t);
  const held = insert(spares, KEY, value('Held'));
  const settling = insert(spares, KEY, value('Sett'));
  const claimed = insert(spares, KEY, value('Clmd'));
  const taken = insert(spares, KEY, value('Take'));
  const dead = insert(spares, KEY, value('Dead'));
  assert.ok(spares.transition(KEY, settling, { status: 'held' }, { status: 'settling' }));
  assert.ok(spares.transition(KEY, claimed, { status: 'held' }, { status: 'claimed', runId: 'run-a' }));
  assert.ok(spares.transition(KEY, taken, { status: 'held' }, { status: 'claimed', runId: 'run-b' }));
  assert.ok(spares.transition(KEY, taken, { status: 'claimed', runId: 'run-b' }, { status: 'taken', takenGen: 7 }));
  assert.ok(spares.transition(KEY, dead, { status: 'held' }, { status: 'dead', code: 'refused' }));
  assert.equal(held, 1);
  for (const label of ['Held', 'Sett', 'Clmd', 'Take', 'Dead']) {
    assert.equal(await cut(w, pass, value(label)), true, `${label}: raw copy withheld`);
    assert.equal(await cut(w, pass, Buffer.from(value(label)).toString('base64')), true, `${label}: base64 copy withheld`);
  }
  assert.equal(await cut(w, pass, 'SpareNeverStoredValueNobodyHolds0123456789ab'), false, 'control: a value the box does not hold passes');
});

test('KBOX-70 the spare of a key that no longer exists (key_gone) is still withheld: the set is read from rows, not keys', async (t) => {
  const { w, pass, spares } = await world(t);
  const seq = insert(spares, GONE, value('Gone'));
  assert.equal(w.core.meta.snapshot().keys.some((k) => k.keyref === GONE), false, 'the key is not in the snapshot');
  assert.ok(spares.transition(GONE, seq, { status: 'held' }, { status: 'dead', code: 'key_gone' }));
  assert.equal(await cut(w, pass, value('Gone')), true);
});

test('KBOX-70 a spare of a key being deleted (key_deleting) is still withheld', async (t) => {
  const { w, pass, spares } = await world(t);
  const seq = insert(spares, KEY, value('Delt'));
  assert.ok(spares.transition(KEY, seq, { status: 'held' }, { status: 'dead', code: 'key_deleting' }));
  assert.equal(await cut(w, pass, value('Delt')), true);
});

test('KBOX-70 a proven spare (its file deleted) is not in the held set, even after the scanner had read it once', async (t) => {
  const { w, pass, spares } = await world(t);
  const seq = insert(spares, KEY, value('Prov'));
  assert.equal(await cut(w, pass, value('Prov')), true, 'held: withheld, and the scanner has now read and cached its forms');
  assert.ok(spares.transition(KEY, seq, { status: 'held' }, { status: 'dead', code: 'lost' }));
  assert.ok(spares.transition(KEY, seq, { status: 'dead' }, { status: 'proven' }));
  w.core.vault.retire(spareRef(KEY), seq);
  assert.equal(await cut(w, pass, value('Prov')), false, 'proven: no entry in the held set');
  const kept = insert(spares, KEY, value('Keep'));
  assert.ok(spares.transition(KEY, kept, { status: 'held' }, { status: 'dead', code: 'lost' }));
  assert.ok(spares.transition(KEY, kept, { status: 'dead' }, { status: 'proven' }));
  assert.equal(await cut(w, pass, value('Keep')), false, 'proven with its value file still in the vault: the row\'s status decides, not the file');
});

test('KBOX-70 the set follows the store: a spare inserted after the scanner ran is withheld on the next response, and one taken back to held stays withheld', async (t) => {
  const { w, pass, spares } = await world(t);
  assert.equal(await cut(w, pass, value('Late')), false, 'nothing held yet');
  const seq = insert(spares, KEY, value('Late'));
  assert.equal(await cut(w, pass, value('Late')), true, 'inserted: withheld at once');
  assert.ok(spares.transition(KEY, seq, { status: 'held' }, { status: 'claimed', runId: 'run-c' }));
  assert.ok(spares.transition(KEY, seq, { status: 'claimed', runId: 'run-c' }, { status: 'taken', takenGen: 3 }));
  assert.ok(spares.transition(KEY, seq, { status: 'taken', takenGen: 3 }, { status: 'held' }));
  assert.equal(await cut(w, pass, value('Late')), true, 'returned to held: still withheld');
});

test('KBOX-70 a row whose file is missing is skipped without a journal code or a refusal; the other spares are still withheld', async (t) => {
  const { w, pass, spares } = await world(t);
  const lost = insert(spares, KEY, value('Miss'));
  const kept = insert(spares, KEY, value('Kept'));
  w.core.vault.retire(spareRef(KEY), lost);
  assert.equal(await cut(w, pass, value('Kept')), true);
  assert.equal(await cut(w, pass, value('Miss')), false);
  assert.deepEqual(w.journal, []);
  assert.deepEqual(liveSpareRows(w.core.db).map((r) => r.seq), [lost, kept], 'the row is still a live one');
});

test('KBOX-70 a spare whose forms cannot be built is journalled forms_unbuildable and does not stop the others', async (t) => {
  const { w, pass, spares } = await world(t);
  spares.insert({ keyref: KEY, value: Buffer.from('ab\0cd'), pasteId: 'paste-nul' });
  insert(spares, KEY, value('Okay'));
  assert.equal(await cut(w, pass, value('Okay')), true);
  assert.ok(w.journal.includes('forms_unbuildable'));
});

test('KBOX-70 a world without the optional spares member holds today\'s set: a stored spare is not withheld', async (t) => {
  const w = await lendWorld(t);
  w.addKey({ keyref: KEY, value: Buffer.from(CURRENT), grants: ['laptop'] });
  const pass = w.enrol('laptop');
  insert(createSpareStore(w.core.db, w.clock, w.core.vault), KEY, value('Abse'));
  assert.equal(await cut(w, pass, value('Abse')), false);
  assert.equal(await cut(w, pass, CURRENT), true, 'the current value is held as before');
});

test('KBOX-70 liveSpareRows lists every row that is not proven, across keys, by key then seq', async (t) => {
  const { w, spares } = await world(t);
  const a = insert(spares, KEY, value('RowA'));
  const g = insert(spares, GONE, value('RowG'));
  const b = insert(spares, KEY, value('RowB'));
  assert.ok(spares.transition(KEY, a, { status: 'held' }, { status: 'dead', code: 'lost' }));
  assert.ok(spares.transition(KEY, a, { status: 'dead' }, { status: 'proven' }));
  assert.deepEqual(liveSpareRows(w.core.db), [
    { keyref: GONE, seq: g },
    { keyref: KEY, seq: b },
  ]);
});

test('KBOX-70 lend of the key gives its generations only: never a spare', async (t) => {
  const { w, pass, spares } = await world(t);
  insert(spares, KEY, value('Lend'));
  const answer = await w.client.lend({ op: 'lend', token_hash: hashToken(pass), keyref: KEY, rule_id: 'models-list' });
  assert.ok(answer.ok);
  assert.equal(Buffer.from(await bytesOf(answer.value)).toString(), CURRENT);
});

// ---------------------------------------------------------------- the share file lists no spare (KBOX-33, revision 8)

const SHAPE: KeyShape = { prefix: 'fk-', alphabet: 'hex', coreLength: { min: 32, max: 32 }, random: true };
const SHARE_VALUE = `fk-${'a1b2c3d4'.repeat(4)}`;

/** The share file's body over the world's real metadata and vault, with fixed salt and randomness. */
async function shareBody(w: LendWorld): Promise<string> {
  const source = createMetaShareSource({ meta: w.core.meta, values: w.core.share.values, shapeOf: () => SHAPE });
  const built = buildShare({ version: 1, issuedAt: 1_700_000_000_000, random: seededRandom(5), keys: await source.keys() });
  return Buffer.from(built.bytes).toString('base64');
}

async function shareWorld(t: TestContext): Promise<{ readonly w: LendWorld; readonly spares: SpareStore }> {
  const w = await lendWorld(t);
  w.addKey({ keyref: KEY, value: Buffer.from(SHARE_VALUE), grants: ['laptop'] });
  return { w, spares: createSpareStore(w.core.db, w.clock, w.core.vault) };
}

test('KBOX-33 KBOX-70 a store with spares held, claimed and dead has a share body byte-identical to the same store with none', async (t) => {
  const before = await shareWorld(t);
  const bodyBefore = await shareBody(before.w);
  const { w, spares } = await shareWorld(t);
  const claimed = insert(spares, KEY, value('Shr1'));
  insert(spares, KEY, value('Shr2'));
  const dead = insert(spares, KEY, value('Shr3'));
  assert.ok(spares.transition(KEY, claimed, { status: 'held' }, { status: 'claimed', runId: 'run-s' }));
  assert.ok(spares.transition(KEY, dead, { status: 'held' }, { status: 'dead', code: 'refused' }));
  assert.equal(await shareBody(w), bodyBefore, 'a spare file adds 0 bytes at rest');
});

test('KBOX-33 KBOX-70 marking a spare taken, with no generation, leaves the share body byte-identical', async (t) => {
  const { w, spares } = await shareWorld(t);
  const seq = insert(spares, KEY, value('Shr4'));
  const before = await shareBody(w);
  assert.ok(spares.transition(KEY, seq, { status: 'held' }, { status: 'claimed', runId: 'run-t' }));
  assert.ok(spares.transition(KEY, seq, { status: 'claimed', runId: 'run-t' }, { status: 'taken', takenGen: 9 }));
  assert.equal(await shareBody(w), before);
});
