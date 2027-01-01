// KBOX-12, KBOX-69: the phone paste page's clearing of values and its words, run in Node (test/support/paste-page.ts). A value is emptied
// only when the box held it; a refused value stays with its reason.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { define } from './support/fake-browser.ts';
import { openPastePage, task } from './support/paste-page.ts';
import type { Box, BoxReply, BoxRequest, PastePage } from './support/paste-page.ts';

const SPARE_TASK: BoxReply = { status: 200, json: task({ values_max: 3 }) };
const ONE_TASK: BoxReply = { status: 200, json: task() };
const isGet = (r: BoxRequest): boolean => r.method === 'GET';
const results = (rows: { index: number; outcome: string; code?: string }[]): BoxReply => ({ status: 422, json: { results: rows } });
const refused = (code: string): BoxReply => ({ status: 422, json: { error: { code: 'rejected', message: 'The value did not pass its checks.', detail: { code } } } });

/** A spare page with two fields filled, `submit` answering the posts. */
async function spareWith(t: Parameters<typeof openPastePage>[0], onPost: (r: BoxRequest) => BoxReply, load: () => BoxReply = () => SPARE_TASK): Promise<PastePage> {
  const box: Box = (r) => (isGet(r) ? load() : onPost(r));
  const page = await openPastePage(t, box);
  await page.click('add-field', 0);
  const fields = page.spareFields();
  assert.equal(fields.length, 2, 'the page holds two spare fields');
  fields.forEach((f, i) => {
    f.input.value = `fake-value-${i}`;
  });
  return page;
}

test('KBOX-69 the spare page empties a field the box held and keeps a refused one with its reason', async (t) => {
  const page = await spareWith(t, () => results([{ index: 0, outcome: 'held' }, { index: 1, outcome: 'refused', code: 'wrong_kind' }]));
  await page.click('send-spares', 3);
  const [held, kept] = page.spareFields();
  assert.equal(held?.input.value, '', 'the held value is gone');
  assert.equal(held?.reason.textContent, '');
  assert.equal(kept?.input.value, 'fake-value-1', 'the refused value stays for a retry');
  assert.match(kept?.reason.textContent ?? '', /wrong_kind/);
});

test('KBOX-69 Finished empties every spare field and its reason', async (t) => {
  const page = await spareWith(t, (r) => ((r.body as { finished?: boolean }).finished === true ? { status: 200, json: {} } : results([{ index: 0, outcome: 'refused', code: 'wrong_kind' }, { index: 1, outcome: 'refused', code: 'duplicate' }])));
  await page.click('send-spares', 3);
  assert.ok(page.spareFields().every((f) => f.input.value !== '' && (f.reason.textContent ?? '') !== ''), 'both fields keep a value and a reason before Finished');
  await page.click('finish', 2);
  for (const f of page.spareFields()) {
    assert.equal(f.input.value, '');
    assert.equal(f.reason.textContent, '');
  }
});

test('KBOX-12 KBOX-69 a task answered 404 on load empties every field', async (t) => {
  let gone = false;
  const page = await spareWith(
    t,
    () => results([{ index: 0, outcome: 'refused', code: 'wrong_kind' }, { index: 1, outcome: 'refused', code: 'wrong_kind' }]),
    () => (gone ? { status: 404, json: { error: { code: 'not_found', message: 'That task is gone.' } } } : SPARE_TASK),
  );
  await page.click('send-spares', 3);
  assert.ok(page.spareFields().every((f) => f.input.value !== '' && (f.reason.textContent ?? '') !== ''), 'both fields keep a value and a reason while the task is open');
  gone = true;
  await page.click('send-spares', 1);
  for (const f of page.spareFields()) {
    assert.equal(f.input.value, '');
    assert.equal(f.reason.textContent, '');
  }
  assert.equal(page.status(), 'That task is gone.');
});

test('KBOX-12 the one-key field is emptied only after the box stored the key, and kept when it refused', async (t) => {
  let stored = false;
  const page = await openPastePage(t, (r) => (isGet(r) ? ONE_TASK : stored ? { status: 201, json: {} } : refused('wrong_kind')));
  page.el('value').value = 'fake-value';
  await page.click('send', 2);
  assert.equal(page.el('value').value, 'fake-value', 'a refused value stays for a retry');
  stored = true;
  await page.click('send', 2);
  assert.equal(page.el('value').value, '');
  assert.equal(page.status(), 'Stored. The key is in the box.');
});

test('KBOX-12 KBOX-69 a value refused duplicate reads "Already in the box: not added again."', async (t) => {
  const WORDS = 'Already in the box: not added again.';
  const spare = await spareWith(t, () => results([{ index: 0, outcome: 'refused', code: 'duplicate' }, { index: 1, outcome: 'refused', code: 'wrong_kind' }]));
  await spare.click('send-spares', 3);
  const [dup, other] = spare.spareFields();
  assert.ok((dup?.reason.textContent ?? '').includes(WORDS));
  assert.ok(!(dup?.reason.textContent ?? '').includes('Not kept'), 'a duplicate is not called not kept');
  assert.equal(other?.reason.textContent, ' Not kept: wrong_kind', 'another code keeps its display');
  const one = await openPastePage(t, (r) => (isGet(r) ? ONE_TASK : refused('duplicate')));
  one.el('value').value = 'fake-value';
  await one.click('send', 2);
  assert.equal(one.status(), WORDS);
  assert.equal(one.el('value').value, 'fake-value');
});

test('KBOX-12 KBOX-69 a connection that breaks on the paste page is said in the box\'s words, never the browser\'s, and the value stays', async (t) => {
  const page = await openPastePage(t, () => ONE_TASK);
  page.el('value').value = 'fake-value';
  define('fetch', () => Promise.reject(new TypeError('Failed to fetch')), t);
  await page.click('send', 0);
  assert.match(page.status(), /No answer from the box/);
  assert.equal(page.el('value').value, 'fake-value');
});
