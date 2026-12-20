// KBOX-68: the spare pool's store. A spare is a value pasted ahead of need; its row is in `key_spares`, its value in the vault at spares/<keyref>/<seq>.
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { Vault } from '../src/ports/vault.ts';
import { keyrefOf } from '../src/pure/class.ts';
import { ApiError } from '../src/pure/errors.ts';
import { checkRegistry } from '../src/pure/profile.ts';
import { POOL_MAX, SPARES_PER_SUBMIT, spareRef, takeOrder, usable } from '../src/pure/spares.ts';
import { openMetaDatabase, inTransaction } from '../src/shell/db.ts';
import { createDeletionStore, ERASED_TABLES } from '../src/shell/deletion-store.ts';
import { createEventHub } from '../src/shell/events.ts';
import { createSpareStore, killSparesIn, proveSparesIn, returnSpareIn, takeSpareIn } from '../src/shell/spare-store.ts';
import type { SpareStore } from '../src/shell/spare-store.ts';
import { createFileVault } from '../src/shell/vault-fs.ts';
import { parse, visit } from './arch/parse.ts';
import { readText, sourcesUnder } from './arch/tree.ts';
import { FakeClock, seededRandom, tempDir } from './kit/index.ts';
import { deleteWorld } from './support/delete-world.ts';
import { FakePlatformWorld } from './fakes/platform.ts';
import { fakeEntry } from './fakes/platform-entry.ts';
import ts from 'typescript';

const DAY = 86_400_000;
const HOUR = 3_600_000;
const KEYREF = keyrefOf('anthropic', ['proj'], 'ADMIN_KEY');
const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);

const isApi = (e: unknown, code: string, detail: string): boolean => e instanceof ApiError && e.code === code && e.detail !== undefined && 'code' in e.detail && e.detail.code === detail;

interface World {
  readonly path: string;
  readonly db: DatabaseSync;
  readonly clock: FakeClock;
  readonly root: string;
  readonly vault: Vault;
  readonly store: SpareStore;
}

async function world(t: TestContext, vault?: (real: Vault, metaPath: string) => Vault): Promise<World> {
  const dir = await tempDir(t);
  const path = join(dir, 'meta.db');
  const db = openMetaDatabase(path, seededRandom(1));
  t.after(() => db.close());
  const clock = new FakeClock(1_000_000);
  const root = join(dir, 'vault');
  const real = createFileVault(root);
  const used = vault === undefined ? real : vault(real, path);
  return { path, db, clock, root, vault: used, store: createSpareStore(db, clock, used) };
}

const add = (w: World, value: string, extra: { platformKeyId?: string; expiresAt?: number } = {}) => w.store.insert({ keyref: KEYREF, value: bytes(value), pasteId: 'pst_1', ...extra });
const statusOf = (w: World, seq: number): string | undefined => w.store.get(KEYREF, seq)?.status;
const rowCount = (w: World): number => (w.db.prepare('SELECT count(*) AS n FROM key_spares').get() as { n: number }).n;

// ------------------------------------------------------------------------------------------------------ pure

test('KBOX-68 spareRef of a keyref made by keyrefOf has four segments and the spares root', () => {
  assert.equal(spareRef(KEYREF), 'spares/anthropic/proj/ADMIN_KEY');
  assert.equal(spareRef(KEYREF).split('/').length, 4);
});

test('KBOX-68 the limits are POOL_MAX 10 and SPARES_PER_SUBMIT 10', () => {
  assert.equal(POOL_MAX, 10);
  assert.equal(SPARES_PER_SUBMIT, 10);
});

test('KBOX-71 take order is earliest expiry first, null expiry last, then seq (a property over every permutation)', () => {
  const row = (seq: number, expiresAt: number | null) => ({ seq, expiresAt });
  const rows = [row(3, null), row(1, 500), row(2, 100), row(4, 100), row(5, null)];
  const expected = [2, 4, 1, 3, 5];
  const permute = <T,>(xs: readonly T[]): T[][] => (xs.length <= 1 ? [[...xs]] : xs.flatMap((x, i) => permute([...xs.slice(0, i), ...xs.slice(i + 1)]).map((rest) => [x, ...rest])));
  for (const p of permute(rows)) assert.deepEqual([...p].sort(takeOrder).map((r) => r.seq), expected);
});

test('KBOX-71 usable: held only, and an expiry no later than grace plus 2 days is out (the exact edge too), one later is in', () => {
  const now = 10 * DAY;
  const grace = 24 * HOUR;
  const edge = now + grace + 2 * DAY;
  const spare = (status: string, expiresAt: number | null) => ({ status, expiresAt }) as Parameters<typeof usable>[0];
  assert.equal(usable(spare('held', null), now, grace), true);
  assert.equal(usable(spare('held', edge), now, grace), false, 'strictly later than now + grace + 2 d (KBOX-71)');
  assert.equal(usable(spare('held', edge - 1), now, grace), false);
  assert.equal(usable(spare('held', edge + 1), now, grace), true);
  for (const status of ['settling', 'claimed', 'taken', 'dead', 'proven']) assert.equal(usable(spare(status, null), now, grace), false, status);
});

// ------------------------------------------------------------------------------------------------------ the store

test('KBOX-68 an insert writes the row and the value file at spares/<keyref>/<seq>, with seq 1 and status held', async (t) => {
  const w = await world(t);
  const spare = add(w, 'value-one');
  assert.equal(spare.seq, 1);
  assert.equal(spare.status, 'held');
  assert.equal(spare.platformState, 'active');
  assert.equal(readFileSync(join(w.root, 'spares', KEYREF, '1'), 'utf8'), 'value-one');
  assert.deepEqual(w.vault.generations(spareRef(KEYREF)), [1]);
});

test('KBOX-68 seq is one more than the highest of any status, after a dead and a proven row, and per key', async (t) => {
  const w = await world(t);
  add(w, 'a');
  add(w, 'b');
  add(w, 'c');
  assert.equal(w.store.transition(KEYREF, 3, { status: 'held' }, { status: 'dead', code: 'absent' }), true);
  assert.equal(w.store.transition(KEYREF, 2, { status: 'held' }, { status: 'dead', code: 'absent' }), true);
  assert.equal(w.store.transition(KEYREF, 3, { status: 'dead' }, { status: 'proven' }), true);
  assert.equal(add(w, 'd').seq, 4);
  const other = w.store.insert({ keyref: keyrefOf('anthropic', ['proj'], 'OTHER'), value: bytes('o'), pasteId: 'p' });
  assert.equal(other.seq, 1);
});

test('KBOX-68 the unique live-id index refuses a second held row with the same platform key id (conflict, no file), and accepts it once the first is taken', async (t) => {
  const w = await world(t);
  add(w, 'a', { platformKeyId: 'id-1' });
  assert.throws(() => add(w, 'b', { platformKeyId: 'id-1' }), (e: unknown) => isApi(e, 'conflict', 'spare_id_live'));
  assert.equal(rowCount(w), 1);
  assert.deepEqual(w.vault.generations(spareRef(KEYREF)), [1]);
  assert.equal(w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'claimed', runId: 'run-1' }), true);
  assert.throws(() => add(w, 'b', { platformKeyId: 'id-1' }), (e: unknown) => e instanceof ApiError, 'a claimed row is still live');
  assert.equal(w.store.transition(KEYREF, 1, { status: 'claimed', runId: 'run-1' }, { status: 'taken', takenGen: 2 }), true);
  assert.equal(add(w, 'b', { platformKeyId: 'id-1' }).seq, 2);
});

test('KBOX-68 a key holds at most POOL_MAX live spares: the eleventh is pool_full, and a dead one frees a place', async (t) => {
  const w = await world(t);
  for (let i = 0; i < POOL_MAX; i += 1) add(w, `v${i}`);
  assert.throws(() => add(w, 'extra'), (e: unknown) => isApi(e, 'rejected', 'pool_full'));
  assert.equal(rowCount(w), POOL_MAX);
  assert.equal(w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'dead', code: 'lost' }), true);
  assert.equal(add(w, 'again').seq, POOL_MAX + 1);
});

test('KBOX-68 an insert whose vault write throws leaves no row and no file', async (t) => {
  const failing = (real: Vault): Vault => ({ ...real, put: () => { throw new Error('disk full'); } });
  const w = await world(t, failing);
  assert.throws(() => add(w, 'a'), /disk full/);
  assert.equal(rowCount(w), 0);
  assert.equal(existsSync(join(w.root, 'spares')), false);
});

test('KBOX-68 write order: the row is committed (seen by a separate connection) when the value file is written, so a crash cannot leave a file without a row', async (t) => {
  let seenAtPut: number | undefined;
  const watching = (real: Vault, metaPath: string): Vault => ({
    ...real,
    put: (ref, gen, value) => {
      const other = new DatabaseSync(metaPath, { readOnly: true });
      try {
        seenAtPut = (other.prepare('SELECT count(*) AS n FROM key_spares').get() as { n: number }).n;
      } finally {
        other.close();
      }
      return real.put(ref, gen, value);
    },
  });
  const w = await world(t, watching);
  add(w, 'a');
  assert.equal(seenAtPut, 1, 'the row was committed before the file was written');
  assert.equal(rowCount(w), 1);
});

test('KBOX-68 a refusal of the insert other than the live-id index (a primary-key one) propagates unchanged, and a refusal by the live-id index is conflict spare_id_live', async (t) => {
  const w = await world(t);
  w.db.exec(
    "CREATE TEMP TRIGGER plant BEFORE INSERT ON key_spares WHEN NEW.paste_id = 'collide' BEGIN INSERT INTO key_spares (keyref, seq, status, paste_id, pasted_at, changed_at) VALUES (NEW.keyref, NEW.seq, 'held', 'planted', 1, 1); END",
  );
  const refused = (): unknown => {
    try {
      w.store.insert({ keyref: KEYREF, value: bytes('x'), pasteId: 'collide' });
    } catch (error) {
      return error;
    }
    return undefined;
  };
  const error = refused();
  assert.ok(error instanceof Error && /UNIQUE/i.test(error.message), 'the raw constraint error');
  assert.equal(error instanceof ApiError, false, 'not mapped to spare_id_live');
  assert.equal(rowCount(w), 0);
  assert.equal(existsSync(join(w.root, 'spares')), false, 'no file');
  add(w, 'a', { platformKeyId: 'id-1' });
  assert.throws(() => add(w, 'b', { platformKeyId: 'id-1' }), (e: unknown) => isApi(e, 'conflict', 'spare_id_live'));
});

test('KBOX-68 an insert whose vault rename fails (real vault) leaves no row and no file', async (t) => {
  const dir = await tempDir(t);
  const db = openMetaDatabase(join(dir, 'meta.db'), seededRandom(1));
  t.after(() => db.close());
  const vault = createFileVault(join(dir, 'vault'), { rename: () => { throw new Error('rename refused'); } });
  const store = createSpareStore(db, new FakeClock(1), vault);
  assert.throws(() => store.insert({ keyref: KEYREF, value: bytes('x'), pasteId: 'p' }));
  assert.equal(store.list(KEYREF).length, 0);
  assert.deepEqual(vault.generations(spareRef(KEYREF)), []);
});

test('KBOX-68 every transition with the wrong expected status, run id or taken_gen changes no row', async (t) => {
  const w = await world(t);
  for (const v of ['a', 'b', 'c', 'd']) add(w, v);
  const t1 = (seq: number, from: Parameters<SpareStore['transition']>[2], to: Parameters<SpareStore['transition']>[3]): boolean => w.store.transition(KEYREF, seq, from, to);
  // wrong status
  assert.equal(t1(1, { status: 'settling' }, { status: 'held' }), false);
  assert.equal(t1(1, { status: 'dead' }, { status: 'proven' }), false);
  assert.equal(t1(1, { status: 'claimed', runId: 'r' }, { status: 'held' }), false);
  assert.equal(t1(1, { status: 'taken', takenGen: 2 }, { status: 'held' }), false);
  assert.equal(statusOf(w, 1), 'held');
  // claimed: another run's id
  assert.equal(t1(2, { status: 'held' }, { status: 'claimed', runId: 'r1' }), true);
  assert.equal(t1(2, { status: 'claimed', runId: 'r2' }, { status: 'held' }), false);
  assert.equal(t1(2, { status: 'claimed', runId: 'r2' }, { status: 'taken', takenGen: 3 }), false);
  assert.equal(t1(2, { status: 'claimed', runId: 'r2' }, { status: 'dead', code: 'refused' }), false);
  assert.equal(w.store.get(KEYREF, 2)?.runId, 'r1');
  assert.equal(statusOf(w, 2), 'claimed');
  // taken: another taken_gen
  assert.equal(t1(2, { status: 'claimed', runId: 'r1' }, { status: 'taken', takenGen: 3 }), true);
  assert.equal(t1(2, { status: 'taken', takenGen: 4 }, { status: 'held' }), false);
  assert.equal(w.store.get(KEYREF, 2)?.takenGen, 3);
  // the same transition twice: the second finds the status moved
  assert.equal(t1(3, { status: 'held' }, { status: 'settling' }), true);
  assert.equal(t1(3, { status: 'held' }, { status: 'settling' }), false);
  // a row that does not exist
  assert.equal(t1(99, { status: 'held' }, { status: 'settling' }), false);
});

test('KBOX-68 a transition the spec does not list is a programming error and writes nothing', async (t) => {
  const w = await world(t);
  add(w, 'a');
  assert.throws(() => w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'taken', takenGen: 2 }), RangeError);
  assert.throws(() => w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'proven' }), RangeError);
  assert.equal(statusOf(w, 1), 'held');
});

test('KBOX-68 each listed transition lands in its target and keeps the columns its status needs', async (t) => {
  const w = await world(t);
  for (const v of ['a', 'b', 'c']) add(w, v);
  assert.equal(w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'settling' }), true);
  assert.equal(w.store.transition(KEYREF, 1, { status: 'settling' }, { status: 'held' }), true);
  assert.equal(w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'settling' }), true);
  assert.equal(w.store.transition(KEYREF, 1, { status: 'settling' }, { status: 'dead', code: 'inactive_outside' }), true);
  assert.equal(w.store.get(KEYREF, 1)?.deadCode, 'inactive_outside');
  assert.equal(w.store.transition(KEYREF, 2, { status: 'held' }, { status: 'claimed', runId: 'r' }), true);
  assert.equal(w.store.transition(KEYREF, 2, { status: 'claimed', runId: 'r' }, { status: 'dead', code: 'duplicate' }), true);
  assert.equal(w.store.transition(KEYREF, 3, { status: 'held' }, { status: 'claimed', runId: 'r' }), true);
  assert.equal(w.store.transition(KEYREF, 3, { status: 'claimed', runId: 'r' }, { status: 'held' }), true);
  assert.equal(w.store.get(KEYREF, 3)?.runId, null, 'back in the pool, no run');
});

test('KBOX-68 a settling row is held and unknown after a restart, and a held row is left alone', async (t) => {
  const w = await world(t);
  add(w, 'a');
  add(w, 'b');
  assert.equal(w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'settling' }), true);
  assert.equal(w.store.returnSettling(), 1);
  assert.equal(statusOf(w, 1), 'held');
  assert.equal(w.store.get(KEYREF, 1)?.platformState, 'unknown');
  assert.equal(w.store.get(KEYREF, 2)?.platformState, 'active');
  assert.equal(w.store.returnSettling(), 0);
});

test('KBOX-68 a spare left settling is held and unknown again when the box opens (openRotation), before any tick', async (t) => {
  const w = await deleteWorld(t);
  const spares = w.rotation.spares;
  spares.insert({ keyref: KEYREF, value: bytes('a'), pasteId: 'pst_1' });
  spares.insert({ keyref: KEYREF, value: bytes('b'), pasteId: 'pst_1' });
  assert.equal(spares.transition(KEYREF, 1, { status: 'held' }, { status: 'settling' }), true);
  assert.equal(spares.get(KEYREF, 1)?.status, 'settling');
  await w.restart();
  const after = w.rotation.spares;
  assert.deepEqual([after.get(KEYREF, 1)?.status, after.get(KEYREF, 1)?.platformState], ['held', 'unknown']);
  assert.equal(after.get(KEYREF, 2)?.platformState, 'active', 'a held row is left alone');
});

test('KBOX-71 claim takes the usable held spare of earliest expiry (null last, then seq), skips one expiring inside grace plus 2 days, and answers none when nothing is usable', async (t) => {
  const w = await world(t);
  const now = w.clock.now();
  const grace = 24 * HOUR;
  add(w, 'never');
  add(w, 'soon', { expiresAt: now + grace + 2 * DAY - 1 });
  add(w, 'later', { expiresAt: now + 30 * DAY });
  add(w, 'sooner', { expiresAt: now + 10 * DAY });
  assert.equal(w.store.claim(KEYREF, 'r1', grace)?.seq, 4);
  assert.equal(w.store.claim(KEYREF, 'r2', grace)?.seq, 3);
  assert.equal(w.store.claim(KEYREF, 'r3', grace)?.seq, 1);
  assert.equal(w.store.claim(KEYREF, 'r4', grace), undefined, 'the one expiring too soon is never claimed');
  assert.equal(statusOf(w, 2), 'held');
  assert.equal(w.store.get(KEYREF, 4)?.runId, 'r1');
});

test('KBOX-73 rebind binds a held row with no platform key id (bound); a bound or moved row is left unchanged (moved)', async (t) => {
  const w = await world(t);
  add(w, 'a');
  add(w, 'b');
  assert.equal(w.store.rebind(KEYREF, 1, { platformKeyId: 'id-9', platformState: 'inactive', expiresAt: 5 }), 'bound');
  const row = w.store.get(KEYREF, 1);
  assert.deepEqual([row?.platformKeyId, row?.platformState, row?.expiresAt], ['id-9', 'inactive', 5]);
  assert.equal(w.store.rebind(KEYREF, 1, { platformKeyId: 'id-1', platformState: 'active', expiresAt: null }), 'moved', 'already bound: a stale restatement does not overwrite it');
  assert.deepEqual([w.store.get(KEYREF, 1)?.platformKeyId, w.store.get(KEYREF, 1)?.platformState], ['id-9', 'inactive']);
  w.store.transition(KEYREF, 2, { status: 'held' }, { status: 'settling' });
  assert.equal(w.store.rebind(KEYREF, 2, { platformKeyId: 'id-2', platformState: 'active', expiresAt: null }), 'moved', 'not held');
  assert.equal(w.store.get(KEYREF, 2)?.platformKeyId, null);
  assert.equal(w.store.rebind(KEYREF, 99, { platformKeyId: 'id-3', platformState: 'active', expiresAt: null }), 'moved', 'no such row');
});

test('KBOX-73 rebind of an id a live spare already holds is id_live, not a raw error, and leaves the row unbound and unchanged', async (t) => {
  const w = await world(t);
  add(w, 'a', { platformKeyId: 'id-1' });
  add(w, 'b');
  const before = w.store.get(KEYREF, 2);
  assert.equal(w.store.rebind(KEYREF, 2, { platformKeyId: 'id-1', platformState: 'inactive', expiresAt: 7 }), 'id_live');
  assert.deepEqual(w.store.get(KEYREF, 2), before);
  assert.equal(w.store.rebind(KEYREF, 2, { platformKeyId: 'id-2', platformState: 'active', expiresAt: null }), 'bound', 'the row can still be bound to another id');
});

test('KBOX-68 markDeadSeen records the first verdict time on a dead row only', async (t) => {
  const w = await world(t);
  add(w, 'a');
  assert.equal(w.store.markDeadSeen(KEYREF, 1, 77), false, 'a held row has no verdict');
  w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'dead', code: 'expired' });
  assert.equal(w.store.markDeadSeen(KEYREF, 1, 77), true);
  assert.equal(w.store.get(KEYREF, 1)?.deadSeenAt, 77);
});

// ------------------------------------------------------------------------------------------------------ in-transaction writers

test('KBOX-68 the four writers open no transaction of their own: each runs inside the caller\'s, and the caller\'s rollback undoes them', async (t) => {
  const w = await world(t);
  for (const v of ['a', 'b', 'c', 'd']) add(w, v);
  const now = w.clock.now();
  w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'claimed', runId: 'r' });
  w.store.transition(KEYREF, 2, { status: 'held' }, { status: 'claimed', runId: 'r' });
  w.store.transition(KEYREF, 2, { status: 'claimed', runId: 'r' }, { status: 'taken', takenGen: 9 });
  w.store.transition(KEYREF, 3, { status: 'held' }, { status: 'dead', code: 'lost' });
  const boom = new Error('caller fails');
  assert.throws(
    () =>
      inTransaction(w.db, () => {
        assert.equal(w.db.isTransaction, true);
        w.db.exec("INSERT INTO key_spares (keyref, seq, status, paste_id, pasted_at, changed_at) VALUES ('callers/own/ROW', 1, 'held', 'p', 1, 1)");
        takeSpareIn(w.db, now, KEYREF, 1, 'r', 7);
        assert.equal(w.db.isTransaction, true, 'still the caller\'s one transaction');
        returnSpareIn(w.db, now, KEYREF, 2, 9);
        assert.equal(w.db.isTransaction, true);
        assert.equal(killSparesIn(w.db, now, KEYREF), 2, 'seqs 2 (just returned) and 4');
        assert.equal(proveSparesIn(w.db, now, KEYREF, [3]), 1);
        assert.equal(w.db.isTransaction, true);
        throw boom;
      }),
    boom,
  );
  assert.deepEqual([1, 2, 3, 4].map((s) => statusOf(w, s)), ['claimed', 'taken', 'dead', 'held']);
  assert.equal(rowCount(w), 4, 'the caller\'s own row went with it');
});

test('KBOX-71 takeSpareIn moves claimed-by-this-run to taken with its generation; a miss throws conflict spare_moved and the whole caller transaction rolls back', async (t) => {
  const w = await world(t);
  add(w, 'a');
  add(w, 'b');
  w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'claimed', runId: 'r1' });
  inTransaction(w.db, () => takeSpareIn(w.db, w.clock.now(), KEYREF, 1, 'r1', 5));
  assert.deepEqual([statusOf(w, 1), w.store.get(KEYREF, 1)?.takenGen], ['taken', 5]);
  const miss = (run: string, seq: number): void =>
    inTransaction(w.db, () => {
      w.db.exec("UPDATE key_spares SET platform_state = 'inactive' WHERE seq = 2");
      w.db.exec("INSERT INTO key_spares (keyref, seq, status, paste_id, pasted_at, changed_at) VALUES ('callers/own/ROW', 1, 'held', 'p', 1, 1)");
      takeSpareIn(w.db, w.clock.now(), KEYREF, seq, run, 6);
    });
  const spareMoved = (e: unknown): boolean => e instanceof ApiError && e.code === 'conflict' && e.detail !== undefined && 'code' in e.detail && e.detail.code === 'spare_moved';
  assert.throws(() => miss('r1', 1), spareMoved, 'already taken');
  assert.throws(() => miss('r1', 2), spareMoved, 'held, not claimed');
  w.store.transition(KEYREF, 2, { status: 'held' }, { status: 'claimed', runId: 'r2' });
  assert.throws(() => miss('r1', 2), spareMoved, 'another run');
  assert.equal(w.store.get(KEYREF, 2)?.platformState, 'active', 'the first statement of the caller transaction was rolled back');
  assert.equal(rowCount(w), 2, 'so was the caller\'s own row, written before the miss');
});

test('KBOX-71 returnSpareIn moves taken-with-this-generation back to held, and throws spare_moved on a miss, rolling back the caller', async (t) => {
  const w = await world(t);
  add(w, 'a');
  w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'claimed', runId: 'r' });
  w.store.transition(KEYREF, 1, { status: 'claimed', runId: 'r' }, { status: 'taken', takenGen: 4 });
  assert.throws(
    () =>
      inTransaction(w.db, () => {
        w.db.exec("INSERT INTO key_spares (keyref, seq, status, paste_id, pasted_at, changed_at) VALUES ('callers/own/ROW', 1, 'held', 'p', 1, 1)");
        returnSpareIn(w.db, w.clock.now(), KEYREF, 1, 5);
      }),
    (e: unknown) => isApi(e, 'conflict', 'spare_moved'),
  );
  assert.equal(statusOf(w, 1), 'taken');
  assert.equal(rowCount(w), 1, 'the caller\'s own row rolled back with the miss');
  inTransaction(w.db, () => returnSpareIn(w.db, w.clock.now(), KEYREF, 1, 4));
  const row = w.store.get(KEYREF, 1);
  assert.deepEqual([row?.status, row?.runId, row?.takenGen], ['held', null, null]);
});

test('KBOX-74 killSparesIn marks every held, settling and claimed spare of the key dead key_deleting and leaves taken, dead, proven and another key alone', async (t) => {
  const w = await world(t);
  for (let i = 0; i < 6; i += 1) add(w, `v${i}`);
  const other = w.store.insert({ keyref: keyrefOf('anthropic', ['proj'], 'OTHER'), value: bytes('o'), pasteId: 'p' });
  w.store.transition(KEYREF, 2, { status: 'held' }, { status: 'settling' });
  w.store.transition(KEYREF, 3, { status: 'held' }, { status: 'claimed', runId: 'r' });
  w.store.transition(KEYREF, 4, { status: 'held' }, { status: 'claimed', runId: 'r' });
  w.store.transition(KEYREF, 4, { status: 'claimed', runId: 'r' }, { status: 'taken', takenGen: 2 });
  w.store.transition(KEYREF, 5, { status: 'held' }, { status: 'dead', code: 'lost' });
  assert.equal(inTransaction(w.db, () => killSparesIn(w.db, w.clock.now(), KEYREF)), 4, 'seqs 1, 2, 3 and 6');
  assert.deepEqual([1, 2, 3, 4, 5, 6].map((s) => statusOf(w, s)), ['dead', 'dead', 'dead', 'taken', 'dead', 'dead']);
  assert.deepEqual([1, 2, 3, 6].map((s) => w.store.get(KEYREF, s)?.deadCode), ['key_deleting', 'key_deleting', 'key_deleting', 'key_deleting']);
  assert.equal(w.store.get(KEYREF, 5)?.deadCode, 'lost');
  assert.equal(w.store.get(other.keyref, other.seq)?.status, 'held');
});

test('KBOX-73 proveSparesIn moves only the listed dead spares to proven; a listed row no longer dead is skipped', async (t) => {
  const w = await world(t);
  for (const v of ['a', 'b', 'c']) add(w, v);
  w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'dead', code: 'expired' });
  w.store.transition(KEYREF, 2, { status: 'held' }, { status: 'dead', code: 'expired' });
  assert.equal(inTransaction(w.db, () => proveSparesIn(w.db, w.clock.now(), KEYREF, [1, 3])), 1);
  assert.deepEqual([1, 2, 3].map((s) => statusOf(w, s)), ['proven', 'dead', 'held']);
  assert.equal(inTransaction(w.db, () => proveSparesIn(w.db, w.clock.now(), KEYREF, [])), 0);
});

// ------------------------------------------------------------------------------------------------------ the deletion store

test('KBOX-62 KBOX-68 key_spares is erased before keys, and the erase deletes the key\'s spare rows and nothing of another key', async (t) => {
  const w = await world(t);
  assert.ok((ERASED_TABLES as readonly string[]).indexOf('key_spares') >= 0);
  assert.ok((ERASED_TABLES as readonly string[]).indexOf('key_spares') < (ERASED_TABLES as readonly string[]).indexOf('keys'));
  add(w, 'a');
  const otherRef = keyrefOf('anthropic', ['proj'], 'OTHER');
  w.store.insert({ keyref: otherRef, value: bytes('o'), pasteId: 'p' });
  const ledgers = createDeletionStore(w.db, w.clock, createEventHub());
  ledgers.erase(KEYREF, 'run-1');
  assert.equal(w.store.list(KEYREF).length, 0);
  assert.equal(w.store.list(otherRef).length, 1);
});

test('KBOX-73 retireBatch with spare seqs proves those dead spares in its transaction; with none (every existing caller) it writes no spare row', async (t) => {
  const w = await world(t);
  add(w, 'a');
  add(w, 'b');
  w.store.transition(KEYREF, 1, { status: 'held' }, { status: 'dead', code: 'expired' });
  w.store.transition(KEYREF, 2, { status: 'held' }, { status: 'dead', code: 'expired' });
  const ledgers = createDeletionStore(w.db, w.clock, createEventHub());
  ledgers.retireBatch(KEYREF, 'run-1', [], false);
  assert.deepEqual([1, 2].map((s) => statusOf(w, s)), ['dead', 'dead']);
  ledgers.retireBatch(KEYREF, 'run-1', [], false, [2]);
  assert.deepEqual([1, 2].map((s) => statusOf(w, s)), ['dead', 'proven']);
});

// ------------------------------------------------------------------------------------------------------ the registry

test('KBOX-4 KBOX-68 the registry check refuses an entry with id spares, and accepts the same entry under another id', () => {
  const entry = fakeEntry(new FakePlatformWorld(seededRandom(4)));
  assert.deepEqual(checkRegistry([{ ...entry, id: 'spares' }]), { ok: false, code: 'reserved_platform', platform: 'spares' });
  assert.equal(checkRegistry([{ ...entry, id: 'sparesx' }]).ok, true);
});

// ------------------------------------------------------------------------------------------------------ one home for the SQL

/** Every file under `root`/src whose string literals hold SQL naming key_spares, other than the two homes. */
async function sparesSqlOutsideHome(root: string): Promise<string[]> {
  const found: string[] = [];
  for (const file of await sourcesUnder(root, 'src/')) {
    if (file === 'src/shell/spare-store.ts' || file === 'src/shell/migrations.ts') continue;
    const sf = parse(file, await readText(root, file));
    visit(sf, (n) => {
      if (!ts.isStringLiteral(n) && !ts.isNoSubstitutionTemplateLiteral(n) && !ts.isTemplateHead(n) && !ts.isTemplateMiddle(n) && !ts.isTemplateTail(n)) return;
      if (/\bkey_spares\b/.test(n.text) && /\b(SELECT|INSERT|UPDATE|DELETE|FROM|INTO|JOIN)\b/i.test(n.text)) found.push(file);
    });
  }
  return found;
}

test('KBOX-68 no SQL text naming key_spares sits outside spare-store.ts and the migration (the table name in ERASED_TABLES is not SQL)', async () => {
  assert.deepEqual(await sparesSqlOutsideHome(new URL('..', import.meta.url).pathname), []);
});

test('KBOX-68 the scan finds a planted statement, in a string and in a template', async (t) => {
  const root = mkdtempSync(join(tmpdir(), 'kbt-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  mkdirSync(join(root, 'src', 'shell'), { recursive: true });
  writeFileSync(join(root, 'src', 'shell', 'planted.ts'), "export const a = 'DELETE FROM key_spares WHERE seq = 1';\n");
  writeFileSync(join(root, 'src', 'shell', 'planted2.ts'), 'export const b = (n: string) => `SELECT * FROM key_spares WHERE keyref = ${n}`;\n');
  writeFileSync(join(root, 'src', 'shell', 'quiet.ts'), "export const c = ['key_spares'];\n");
  assert.deepEqual((await sparesSqlOutsideHome(root)).sort(), ['src/shell/planted.ts', 'src/shell/planted2.ts']);
});
