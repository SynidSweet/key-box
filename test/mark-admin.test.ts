// KBOX-34 (revision 11): `mark_admin` on `POST /api/keys`, and what the phone says about a key that is marked.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { listAll } from './kit/index.ts';
import { PASTE_PLATFORM, routesWorld } from './support/routes-world.ts';

const SENTENCE = 'It is kept as an admin key: every change to it asks you, and a machine you allow can use it through the box without seeing it.';
const KEYREF = 'fake/shop/OPENAI_KEY';
const body = (over: object = {}): object => ({ platform: 'fake', name: 'OPENAI_KEY', projects: ['shop'], scope: { items: ['read'] }, ...over });

test('KBOX-34 a marked key on a platform with an issuer is answered 202 with an approval, and nothing is made before it', async (t) => {
  const w = await routesWorld(t);
  const reply = await w.api('/api/keys', { json: body({ mark_admin: true }) });
  assert.equal(reply.status, 202, reply.body);
  const answer = reply.json() as { keyref: string; class: string; approval_id: string };
  assert.deepEqual([answer.keyref, answer.class], [KEYREF, 'admin']);
  assert.equal((await listAll(w.platform.lister, w.platform.master())).length, 0, 'nothing issued');
  assert.equal(w.rotation.store.key(KEYREF), undefined);
  assert.deepEqual((await w.queue()).map((q) => [q.approval_id, q.kind]), [[answer.approval_id, 'add_key']]);
});

test('KBOX-34 an approved marked key is made as an admin key and stored with the mark', async (t) => {
  const w = await routesWorld(t);
  await w.api('/api/keys', { json: body({ mark_admin: true }) });
  const [item] = await w.queue();
  assert.ok(item);
  const execute = w.rotation.executors.add_key;
  assert.ok(execute);
  const action = { kind: 'add_key', platform: 'fake', name: 'OPENAI_KEY', projects: ['shop'], scope: { items: ['read'] }, mark_admin: true } as const;
  assert.deepEqual(await execute({ approvalId: item.approval_id, revision: item.revision, action, requester: { kind: 'box' }, proof: undefined }), { result: 'done' });
  assert.equal(w.rotation.store.key(KEYREF)?.class, 'admin');
  assert.equal(w.rotation.store.keyInfo(KEYREF)?.markAdmin, true);
});

test('KBOX-34 any mark_admin value but true is bad_request and nothing is opened', async (t) => {
  const w = await routesWorld(t);
  for (const mark_admin of [false, 'true', 1, null, {}]) {
    assert.equal((await w.api('/api/keys', { json: body({ mark_admin }) })).status, 400, JSON.stringify(mark_admin));
  }
  assert.equal((await w.queue()).length, 0);
  assert.equal(w.rotation.store.keys().length, 0);
});

test('KBOX-34 the mark lowers nothing: a master scope stays master', async (t) => {
  const w = await routesWorld(t);
  const reply = await w.api('/api/keys', { json: body({ scope: { items: ['master'] }, mark_admin: true }) });
  assert.equal(reply.status, 202, reply.body);
  assert.equal((reply.json() as { class: string }).class, 'master');
});

test('KBOX-8 the approval page of a marked key says it is kept as an admin key, and an unmarked admin key does not', async (t) => {
  const w = await routesWorld(t);
  // One add_key waits per platform: the unmarked page is read first, then the marked request replaces it.
  await w.api('/api/keys', { json: body({ scope: { items: ['admin'] } }) });
  const [unmarked] = await w.queue();
  await w.api('/api/keys', { json: body({ mark_admin: true }) });
  const [marked] = await w.queue();
  assert.ok(marked && unmarked);
  assert.ok(marked.lines.includes(SENTENCE), marked.lines.join('\n'));
  assert.equal(unmarked.lines.includes(SENTENCE), false);
});

test('KBOX-12 the paste page of a marked key says the same sentence', async (t) => {
  const w = await routesWorld(t);
  const reply = await w.api('/api/keys', { json: body({ platform: PASTE_PLATFORM, mark_admin: true }) });
  assert.equal(reply.status, 202, reply.body);
  const id = (reply.json() as { paste_task_id: string }).paste_task_id;
  const page = await w.call(`/p/${id}`, { cookie: await w.view() });
  assert.equal(page.status, 200, page.body);
  assert.ok((page.json() as { lines: string[] }).lines.includes(SENTENCE), page.body);
});

test('KBOX-34 mark_admin on a scope the adapter classes master is mark_on_master and nothing is opened', async (t) => {
  const w = await routesWorld(t);
  for (const platform of ['fake', PASTE_PLATFORM]) {
    const reply = await w.api('/api/keys', { json: body({ platform, scope: { items: ['master'] }, mark_admin: true }) });
    assert.equal(reply.status, 422, reply.body);
    assert.equal((reply.json() as { error: { detail: { code: string } } }).error.detail.code, 'mark_on_master');
    assert.equal((await w.call('/app/pastes', { cookie: await w.view() })).body, '{"pastes":[]}');
  }
  assert.equal((await w.queue()).length, 0);
});
