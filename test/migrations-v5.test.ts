// KBOX-56 and KBOX-73: migration 5 of meta.db adds `key_spares.bind_undone_at` (null: the binding was never undone), additively.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { openMetaDatabase } from '../src/shell/db.ts';
import { META_MIGRATIONS } from '../src/shell/migrations.ts';
import { seededRandom, tempDir } from './kit/index.ts';

const COLUMNS_V4 = ['keyref', 'seq', 'status', 'platform_key_id', 'platform_state', 'expires_at', 'paste_id', 'pasted_at', 'run_id', 'taken_gen', 'dead_code', 'dead_seen_at', 'changed_at'];
const versionOf = (db: DatabaseSync): number => (db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version;
const columnsOf = (db: DatabaseSync, table: string): string[] => (db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]).map((c) => c.name);
const row = (seq: number): string => `INSERT INTO key_spares (keyref, seq, status, platform_key_id, paste_id, pasted_at, changed_at) VALUES ('p/x/K', ${seq}, 'held', 'pk_${seq}', 'pst', 1, 1)`;

/** A meta.db as the release before this one left it: version 4, `key_spares` without the column, two rows in it. */
async function versionFour(t: Parameters<typeof tempDir>[0]): Promise<string> {
  const path = join(await tempDir(t), 'meta.db');
  const db = openMetaDatabase(path, seededRandom(1));
  db.exec('ALTER TABLE key_spares DROP COLUMN bind_undone_at; PRAGMA user_version = 4');
  db.exec(row(1));
  db.exec(row(2));
  db.close();
  return path;
}

test('KBOX-56 KBOX-73 the newest meta.db version is 5', () => {
  assert.equal(META_MIGRATIONS.length, 5);
});

test('KBOX-56 KBOX-73 a version-4 meta.db reaches version 5 with every spare row kept and bind_undone_at null on each', async (t) => {
  const path = await versionFour(t);
  const db = openMetaDatabase(path, seededRandom(1));
  t.after(() => db.close());
  assert.equal(versionOf(db), 5);
  assert.deepEqual(columnsOf(db, 'key_spares'), [...COLUMNS_V4, 'bind_undone_at']);
  const rows = db.prepare('SELECT seq, platform_key_id, bind_undone_at FROM key_spares ORDER BY seq').all();
  assert.deepEqual(
    rows.map((r) => ({ ...r })),
    [
      { seq: 1, platform_key_id: 'pk_1', bind_undone_at: null },
      { seq: 2, platform_key_id: 'pk_2', bind_undone_at: null },
    ],
  );
});

test('KBOX-56 KBOX-73 migration 5 is applied once: reopening a version-5 file changes nothing, and a value written to the column stays', async (t) => {
  const path = await versionFour(t);
  const first = openMetaDatabase(path, seededRandom(1));
  first.exec('UPDATE key_spares SET bind_undone_at = 77 WHERE seq = 2');
  first.close();
  const db = openMetaDatabase(path, seededRandom(1));
  t.after(() => db.close());
  assert.equal(versionOf(db), 5);
  assert.deepEqual(
    (db.prepare('SELECT seq, bind_undone_at FROM key_spares ORDER BY seq').all() as { seq: number; bind_undone_at: number | null }[]).map((r) => ({ ...r })),
    [
      { seq: 1, bind_undone_at: null },
      { seq: 2, bind_undone_at: 77 },
    ],
  );
});
