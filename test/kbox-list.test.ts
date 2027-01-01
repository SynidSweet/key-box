// `kbox status` keeps the names of the box's keys beside the pass (`keys.json`), and `kbox keys` prints them with the box out of reach: what
// the owner needs if the box is gone. No value is ever in it.
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { MADE_UP_PASS, fakeBox, kboxHome, refusal, runKbox } from './support/kbox-box.ts';
import type { FakeAnswer } from './support/kbox-box.ts';

const VALUE = 'made-up-value-that-must-never-be-kept';
const key = (keyref: string, klass: string, ids: readonly (string | null)[]) => {
  const [platform, project, name] = keyref.split('/');
  return {
    keyref,
    platform,
    name,
    projects: [project],
    class: klass,
    status: 'works',
    schedule: { next_due_at: null },
    live_generations: ids.map((id, i) => ({ gen: i + 1, status: 'current', platform_key_id: id })),
    // A member the box does not send and kbox must not keep if it ever did.
    value: VALUE,
  };
};
const META = {
  cursor: 1,
  box: { release: 'a'.repeat(64), epoch: '0123abcd' },
  keys: [key('openai/shop/ORDINARY', 'ordinary', ['key_o1', 'key_o2']), key('openai/shop/MASTER', 'master', ['key_m']), key('anthropic/shop/ADMIN', 'admin', [null])],
  machines: [],
  approvals: [],
};
const KEPT = [
  { keyref: 'openai/shop/ORDINARY', platform: 'openai', projects: ['shop'], class: 'ordinary', platform_key_ids: ['key_o1', 'key_o2'] },
  { keyref: 'openai/shop/MASTER', platform: 'openai', projects: ['shop'], class: 'master', platform_key_ids: ['key_m'] },
  { keyref: 'anthropic/shop/ADMIN', platform: 'anthropic', projects: ['shop'], class: 'admin', platform_key_ids: [] },
];

/** A box that answers status with `META` until `down()`. */
async function statused(t: TestContext) {
  const home = await kboxHome(t);
  let up = true;
  const box = await fakeBox(t, home, (r): FakeAnswer => (!up ? 'drop' : r.target === '/api/meta' ? { status: 200, json: META } : refusal(404, 'not_found')));
  home.writePass(box.origin, MADE_UP_PASS);
  const kbox = (...args: string[]) => runKbox(t, home, args);
  return { home, box, kbox, list: join(home.dir, 'keys.json'), down: () => void (up = false) };
}

test('status keeps the key list beside the pass, readable by its user only, with names and platform key ids and no value', async (t) => {
  const { home, kbox, list } = await statused(t);
  const before = Date.now();
  const done = await kbox('status');
  assert.equal(done.status, 0, done.stderr);
  assert.equal(statSync(list).mode & 0o777, 0o600);
  const text = readFileSync(list, 'utf8');
  const kept = JSON.parse(text) as { taken_at: number; keys: unknown };
  assert.deepEqual(Object.keys(kept).sort(), ['keys', 'taken_at']);
  assert.ok(kept.taken_at >= before && kept.taken_at <= Date.now());
  assert.deepEqual(kept.keys, KEPT);
  assert.equal(text.includes(VALUE) || text.includes(MADE_UP_PASS), false);
  assert.deepEqual(readdirSync(home.dir).sort(), ['control', 'keys.json'], 'no part file is left');
});

test('a later status replaces the kept list, and a failed one leaves it as it was', async (t) => {
  const { kbox, list, down } = await statused(t);
  writeFileSync(list, 'old', { mode: 0o600 });
  assert.equal((await kbox('status', '--json')).status, 0);
  const text = readFileSync(list, 'utf8');
  assert.equal((JSON.parse(text) as { keys: unknown[] }).keys.length, 3);
  down();
  assert.equal((await kbox('status')).status, 1);
  assert.equal(readFileSync(list, 'utf8'), text);
});

test('keys prints the kept list with its time, master first, then admin, then ordinary, and needs no box and no pass', async (t) => {
  const { home, kbox, box, list, down } = await statused(t);
  await kbox('status');
  down();
  writeFileSync(home.file, 'not a pass', { mode: 0o600 });
  const asked = box.requests.length;
  const done = await kbox('keys');
  assert.equal(done.status, 0, done.stderr);
  assert.equal(box.requests.length, asked, 'the box is not asked');
  const taken = new Date((JSON.parse(readFileSync(list, 'utf8')) as { taken_at: number }).taken_at).toISOString().slice(0, 16).replace('T', ' ');
  assert.ok(done.stdout.includes(`${taken} UTC`), done.stdout);
  const rows = done.stdout.split('\n').filter((l) => l.startsWith('  '));
  assert.deepEqual(rows.map((l) => l.trim().split(/\s+/).slice(0, 2)), [['master', 'openai/shop/MASTER'], ['admin', 'anthropic/shop/ADMIN'], ['ordinary', 'openai/shop/ORDINARY']]);
  assert.match(rows[2] ?? '', /openai.*shop.*key_o1, key_o2/);
});

test('keys without a kept list says to run status, and a list that cannot be trusted or read is refused', async (t) => {
  const home = await kboxHome(t);
  const none = await runKbox(t, home, ['keys']);
  assert.equal(none.status, 1);
  assert.match(none.stderr, /kbox status/);
  home.writePass('https://localhost:1', MADE_UP_PASS);
  const list = join(home.dir, 'keys.json');
  writeFileSync(list, '{"taken_at":1,"keys":[{"keyref":"a/b/C"}]}', { mode: 0o600 });
  const broken = await runKbox(t, home, ['keys']);
  assert.equal(broken.status, 1);
  assert.match(broken.stderr, /not a key list/);
  assert.equal(broken.stdout, '');
});

test('keys refuses a list that others can write', async (t) => {
  const { kbox, list } = await statused(t);
  await kbox('status');
  chmodSync(list, 0o666);
  const done = await kbox('keys');
  assert.equal(done.status, 1);
  assert.match(done.stderr, /open to others/);
});

test('a status whose list cannot be written still prints the status, and says the list was not kept', async (t) => {
  const { kbox, list } = await statused(t);
  mkdirSync(join(list, 'in-the-way'), { recursive: true });
  const done = await kbox('status');
  assert.equal(done.status, 1);
  assert.match(done.stdout, /openai\/shop\/MASTER/);
  assert.match(done.stderr, /keys\.json.*was not kept/);
  assert.equal(existsSync(join(list, 'in-the-way')), true);
});
