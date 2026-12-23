// KBOX-30 (Revision 10): each key in GET /api/meta lists its current, grace and pending generations with the platform's own key id.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { KeyRow } from '../src/ports/meta.ts';
import { openMetaDatabase } from '../src/shell/db.ts';
import { createEventHub } from '../src/shell/events.ts';
import { createMetaStore } from '../src/shell/meta.ts';
import { FakeClock, seededRandom, seedFor, tempDir } from './kit/index.ts';

const KEYREF = 'fake/shop/FAKE_KEY';
const keyRow: KeyRow = {
  keyref: KEYREF,
  platform: 'fake',
  name: 'FAKE_KEY',
  projects: ['shop'],
  class: 'admin',
  status: 'works',
  gen_current: 3,
  schedule: { rotate_every_days: 30, grace_hours: 24, next_due_at: 123456, expires_at: null },
  coverage: null,
  last_use_at: null,
};

async function world(t: TestContext, gens: readonly [number, string, string | null][]) {
  const dir = await tempDir(t);
  const db = openMetaDatabase(join(dir, 'meta.db'), seededRandom(seedFor(process.env)));
  t.after(() => db.close());
  const store = createMetaStore(db, new FakeClock(9000), createEventHub());
  store.putKey(keyRow);
  for (const [gen, status, id] of gens) db.prepare('INSERT INTO rotation_gens (keyref, gen, status, platform_key_id) VALUES (?, ?, ?, ?)').run(KEYREF, gen, status, id);
  return store;
}

test('KBOX-30 GET /api/meta lists each key\'s current, grace and pending generations with the platform\'s key id', async (t) => {
  const store = await world(t, [[3, 'current', 'fake-id-c'], [2, 'grace', 'fake-id-g'], [4, 'pending', 'fake-id-p']]);
  assert.deepEqual(store.controlSnapshot().keys[0]?.live_generations, [
    { gen: 2, status: 'grace', platform_key_id: 'fake-id-g' },
    { gen: 3, status: 'current', platform_key_id: 'fake-id-c' },
    { gen: 4, status: 'pending', platform_key_id: 'fake-id-p' },
  ]);
});

test('KBOX-30 retired and failed generations are not listed, and a pasted generation has a null id', async (t) => {
  const store = await world(t, [[1, 'retired', 'fake-id-r'], [2, 'failed', 'fake-id-f'], [3, 'current', null]]);
  assert.deepEqual(store.controlSnapshot().keys[0]?.live_generations, [{ gen: 3, status: 'current', platform_key_id: null }]);
});

test('KBOX-30 no value appears in the meta body', async (t) => {
  const store = await world(t, [[3, 'current', 'fake-id-c']]);
  const live = store.controlSnapshot().keys[0]?.live_generations ?? [];
  for (const g of live) assert.deepEqual(Object.keys(g).sort(), ['gen', 'platform_key_id', 'status']);
});

test('KBOX-30 only GET /api/meta\'s snapshot carries live_generations', async (t) => {
  const store = await world(t, [[3, 'current', 'fake-id-c']]);
  assert.equal('live_generations' in (store.snapshot().keys[0] ?? {}), false);
  assert.equal('live_generations' in (store.controlSnapshot().keys[0] ?? {}), true);
});
