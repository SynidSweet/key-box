// KBOX-56 and KBOX-68: migration 4 of meta.db creates `key_spares` and its two indexes, additively, with no REFERENCES.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { openMetaDatabase } from '../src/shell/db.ts';
import { META_MIGRATIONS } from '../src/shell/migrations.ts';
import { seededRandom, tempDir } from './kit/index.ts';

const COLUMNS = ['keyref', 'seq', 'status', 'platform_key_id', 'platform_state', 'expires_at', 'paste_id', 'pasted_at', 'run_id', 'taken_gen', 'dead_code', 'dead_seen_at', 'changed_at'];
const versionOf = (db: DatabaseSync): number => (db.prepare('PRAGMA user_version').get() as { user_version: number }).user_version;
const columnsOf = (db: DatabaseSync, table: string): string[] => (db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[]).map((c) => c.name);
const KEY = "INSERT INTO keys (keyref, platform, name, projects_json, class, status, gen_current, rotate_every_days, grace_hours) VALUES ('p/x/K', 'p', 'K', '[]', 'admin', 'works', 1, 30, 24)";

/** A meta.db as the release before this one left it: version 3, no `key_spares`, rows in the older tables. */
async function versionThree(t: Parameters<typeof tempDir>[0]): Promise<string> {
  const path = join(await tempDir(t), 'meta.db');
  const db = openMetaDatabase(path, seededRandom(1));
  db.exec('DROP INDEX key_spares_one_live_id; DROP INDEX key_spares_by_run; DROP TABLE key_spares; PRAGMA user_version = 3');
  db.exec(KEY);
  db.close();
  return path;
}

// The newest-version pin moved to test/migrations-v5.test.ts (META_MIGRATIONS.length 5) with migration 5 (key_spares.bind_undone_at, KBOX-73);
// a version-3 file now reaches that newest version, so the checks below compare with META_MIGRATIONS.length and with the columns migration 5 adds.
test('KBOX-56 KBOX-68 a version-3 meta.db reaches version 4 with every row kept and an empty key_spares with the spec columns', async (t) => {
  const path = await versionThree(t);
  const db = openMetaDatabase(path, seededRandom(1));
  t.after(() => db.close());
  assert.equal(versionOf(db), META_MIGRATIONS.length);
  assert.deepEqual(columnsOf(db, 'key_spares'), [...COLUMNS, 'bind_undone_at']);
  assert.equal((db.prepare('SELECT count(*) AS n FROM key_spares').get() as { n: number }).n, 0);
  assert.equal((db.prepare('SELECT count(*) AS n FROM keys').get() as { n: number }).n, 1);
  const indexes = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'key_spares' AND name NOT LIKE 'sqlite_%' ORDER BY name").all() as { name: string }[]).map((r) => r.name);
  assert.deepEqual(indexes, ['key_spares_by_run', 'key_spares_one_live_id']);
});

test('KBOX-68 key_spares holds no REFERENCES, so the earlier release erase (DELETE FROM keys) succeeds with spare rows and foreign keys on', async (t) => {
  const db = openMetaDatabase(join(await tempDir(t), 'meta.db'), seededRandom(1));
  t.after(() => db.close());
  assert.deepEqual(db.prepare('PRAGMA foreign_key_list(key_spares)').all(), []);
  assert.equal((db.prepare('PRAGMA foreign_keys').get() as { foreign_keys: number }).foreign_keys, 1);
  db.exec(KEY);
  db.exec("INSERT INTO key_spares (keyref, seq, status, paste_id, pasted_at, changed_at) VALUES ('p/x/K', 1, 'held', 'pst', 1, 1)");
  db.exec("DELETE FROM keys WHERE keyref = 'p/x/K'");
  assert.equal((db.prepare('SELECT count(*) AS n FROM key_spares').get() as { n: number }).n, 1);
});

test('KBOX-68 the table refuses a bad status, a claimed row without a run, a taken row without a generation, a dead row without a code and a seq below 1', async (t) => {
  const db = openMetaDatabase(join(await tempDir(t), 'meta.db'), seededRandom(1));
  t.after(() => db.close());
  const row = (seq: number, status: string, extra = ''): string => `INSERT INTO key_spares (keyref, seq, status, paste_id, pasted_at, changed_at${extra === '' ? '' : ', ' + extra.split('=')[0]}) VALUES ('p/x/K', ${seq}, '${status}', 'pst', 1, 1${extra === '' ? '' : ', ' + extra.split('=')[1]})`;
  assert.throws(() => db.exec(row(1, 'bogus')), /CHECK/);
  assert.throws(() => db.exec(row(2, 'claimed')), /CHECK/);
  assert.throws(() => db.exec(row(3, 'taken')), /CHECK/);
  assert.throws(() => db.exec(row(4, 'dead')), /CHECK/);
  assert.throws(() => db.exec(row(0, 'held')), /CHECK/);
  db.exec(row(5, 'claimed', "run_id='run'"));
  db.exec(row(6, 'taken', 'taken_gen=2'));
  db.exec(row(7, 'dead', "dead_code='lost'"));
});

test('KBOX-56 migration 4 is applied once: reopening a version-4 file changes nothing', async (t) => {
  const path = await versionThree(t);
  openMetaDatabase(path, seededRandom(1)).close();
  const db = openMetaDatabase(path, seededRandom(1));
  t.after(() => db.close());
  assert.equal(versionOf(db), META_MIGRATIONS.length);
});
