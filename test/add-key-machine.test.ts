// KBOX-34 (revision 11): an `add_key` that names a machine (`label`) says so on the phone, and the paste that makes the key grants it. A
// master is never lent, so `label` on a master result is refused before anything is opened.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { PASTE_PLATFORM, pasteValue, routesWorld } from './support/routes-world.ts';
import type { PasteView, RoutesWorld } from './support/routes-world.ts';

const SENTENCE = 'The machine laptop can use it as soon as it is made.';
const HEX = '0123456789abcdef0123456789abcdef';
const body = (over: object = {}): object => ({ platform: 'fake', name: 'OPENAI_KEY', projects: ['shop'], scope: { items: ['admin'] }, ...over });
const pasteBody = (over: object = {}): object => body({ platform: PASTE_PLATFORM, ...over });

async function pastePage(w: RoutesWorld, request: object) {
  const reply = await w.api('/api/keys', { json: request });
  assert.equal(reply.status, 202, reply.body);
  const id = (reply.json() as { paste_task_id: string }).paste_task_id;
  const cookie = await w.view();
  const page = await w.call(`/p/${id}`, { cookie });
  assert.equal(page.status, 200, page.body);
  return { id, cookie, view: page.json() as PasteView & { lines: string[] } };
}

test('KBOX-8 the approval page of an add_key that names a machine says the machine can use it, and one without a machine does not', async (t) => {
  const w = await routesWorld(t);
  await w.api('/api/keys', { json: body() });
  const [unnamed] = await w.queue();
  await w.api('/api/keys', { json: body({ label: 'laptop' }) });
  const [named] = await w.queue();
  assert.ok(named && unnamed);
  assert.ok(named.lines.includes(SENTENCE), named.lines.join('\n'));
  assert.equal(unnamed.lines.some((l) => l.includes('can use it as soon as')), false);
});

test('KBOX-34 the paste page of a key that names a machine says so, and the paste grants that machine', async (t) => {
  const w = await routesWorld(t);
  const { id, cookie, view } = await pastePage(w, pasteBody({ label: 'laptop' }));
  assert.ok(view.lines.includes(SENTENCE), view.lines.join('\n'));
  w.accepted.add(pasteValue(HEX));
  const stored = await w.call(`/p/${id}`, { cookie, json: { value: pasteValue(HEX), proof: w.pasteProof(view) } });
  assert.equal(stored.status, 201, stored.body);
  const key = w.parts.meta.snapshot().keys.find((k) => k.keyref === 'pasteco/shop/OPENAI_KEY');
  assert.deepEqual(key?.grants, [{ machine: 'laptop' }]);
});

test('KBOX-34 a machine named for a master key is label_on_master and nothing is opened', async (t) => {
  const w = await routesWorld(t);
  for (const platform of ['fake', PASTE_PLATFORM]) {
    const reply = await w.api('/api/keys', { json: body({ platform, scope: { items: ['master'] }, label: 'laptop' }) });
    assert.equal(reply.status, 422, reply.body);
    assert.equal((reply.json() as { error: { detail: { code: string } } }).error.detail.code, 'label_on_master');
    assert.equal((await w.call('/app/pastes', { cookie: await w.view() })).body, '{"pastes":[]}');
  }
});
