// `kbox add-key`, `propose`, `grant` and `status`: against the real core's key routes behind a TLS front.
import assert from 'node:assert/strict';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { kboxHome, runKbox, tlsFront } from './support/kbox-box.ts';
import { PASTE_PLATFORM, routesWorld } from './support/routes-world.ts';

const SENTENCE = 'It is kept as an admin key: every change to it asks you, and a machine you allow can use it through the box without seeing it.';

async function connected(t: TestContext) {
  const w = await routesWorld(t);
  const home = await kboxHome(t);
  const origin = await tlsFront(t, home, join(w.stateDir, '..', 'http.sock'));
  home.writePass(origin, w.control);
  return { w, kbox: (...args: string[]) => runKbox(t, home, args) };
}

const ADD = ['add-key', '--platform', 'fake', '--name', 'OPENAI_KEY', '--project', 'shop'];

test('add-key --admin opens the approval and says to approve it on the phone', async (t) => {
  const { w, kbox } = await connected(t);
  const done = await kbox(...ADD, '--scope', 'read', '--admin');
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /approve/i);
  assert.match(done.stdout, /fake\/shop\/OPENAI_KEY/);
  const [item] = await w.queue();
  assert.ok(item?.lines.includes(SENTENCE));
});

test('add-key of an ordinary key says it is made at once, and status then shows the key, its machine and no waiting', async (t) => {
  const { w, kbox } = await connected(t);
  const done = await kbox(...ADD, '--label', 'ws-1');
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /made/i);
  assert.equal(w.rotation.store.key('fake/shop/OPENAI_KEY')?.class, 'ordinary');
  const status = await kbox('status', '--json');
  assert.equal(status.status, 0, status.stderr);
  const seen = JSON.parse(status.stdout) as { keys: { keyref: string; class: string; status: string }[]; machines: { label: string }[]; waiting: unknown[]; bench_over: unknown };
  assert.deepEqual(seen.keys.map((k) => [k.keyref, k.class, k.status]), [['fake/shop/OPENAI_KEY', 'ordinary', 'works']]);
  assert.ok(seen.machines.some((m) => m.label === 'mission-control'));
  assert.deepEqual([seen.waiting, seen.bench_over], [[], null]);
});

test('add-key on a paste platform says to paste on the phone', async (t) => {
  const { kbox } = await connected(t);
  const done = await kbox('add-key', '--platform', PASTE_PLATFORM, '--name', 'ANTHROPIC_KEY', '--project', 'shop', '--admin');
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /paste/i);
});

test('status shows what waits on the phone, and bench.over once the box has written facts', async (t) => {
  const { w, kbox } = await connected(t);
  await kbox(...ADD, '--admin');
  writeFileSync(join(w.stateDir, 'bootstrap-facts.json'), JSON.stringify({ bench: { over: [{ item: 'update.copy', measured: 40000, budget: 30000, unit: 'ms' }] } }));
  const done = await kbox('status');
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /Add a key on fake: OPENAI_KEY/);
  assert.match(done.stdout, /update\.copy.*40000.*30000/);
});

test('grant and propose open an approval; a kind with its own route is refused before anything is sent', async (t) => {
  const { w, kbox } = await connected(t);
  await kbox(...ADD);
  const granted = await kbox('grant', 'fake/shop/OPENAI_KEY', 'laptop');
  assert.equal(granted.status, 0, granted.stderr);
  const demote = await kbox('propose', '{"kind":"set_schedule","keyref":"fake/shop/OPENAI_KEY","rotate_every_days":30,"grace_hours":2}');
  assert.equal(demote.status, 0, demote.stderr);
  assert.deepEqual((await w.queue()).map((q) => q.kind).sort(), ['grant', 'set_schedule']);
  for (const action of ['{"kind":"add_key","platform":"fake","name":"K","projects":["a"],"scope":{"items":[]}}', '{"kind":"enrol","label":"x","token_sha256":"' + 'a'.repeat(64) + '","address":"1.2.3.4"}']) {
    const refused = await kbox('propose', action);
    assert.equal(refused.status, 2, refused.stderr);
  }
  assert.equal((await w.queue()).length, 2);
});

test('add-key --label for a master key says in plain words that a master is lent to no machine', async (t) => {
  const { kbox } = await connected(t);
  const done = await kbox(...ADD, '--scope', 'master', '--label', 'ws-1');
  assert.equal(done.status, 1);
  assert.match(done.stderr, /label_on_master.*never lent.*leave out --label/);
});

test('add-key --admin for a master key says in plain words to leave out --admin', async (t) => {
  const { kbox } = await connected(t);
  const done = await kbox(...ADD, '--scope', 'master', '--admin');
  assert.equal(done.status, 1);
  assert.match(done.stderr, /mark_on_master.*never lent.*leave out --admin/);
});

test('add-key on a paste platform names the app and prints no address, and asks for no grant: the paste grants the machine', async (t) => {
  const { kbox } = await connected(t);
  const done = await kbox('add-key', '--platform', PASTE_PLATFORM, '--name', 'ANTHROPIC_KEY', '--project', 'shop', '--admin', '--label', 'ws-1');
  assert.equal(done.status, 0, done.stderr);
  assert.match(done.stdout, /Open the Key box app on your phone: it waits there to be pasted/);
  assert.doesNotMatch(done.stdout, /https:|paste\.html|kbox grant/);
});
