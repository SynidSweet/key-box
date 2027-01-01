// How `kbox` tells its three failures apart: nothing was sent, the answer was lost after sending, and the box refused with its code.
// A refusal is one line with what to do next. Exit codes: 1 refused or failed, 2 usage, 3 outcome not known.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { MADE_UP_PASS, fakeBox, kboxHome, refusal, runKbox } from './support/kbox-box.ts';
import type { FakeAnswer } from './support/kbox-box.ts';

const GRANT = ['grant', 'openai/shop/KEY', 'laptop'];

async function against(t: TestContext, answer: FakeAnswer) {
  const home = await kboxHome(t);
  const box = await fakeBox(t, home, () => answer);
  home.writePass(box.origin, MADE_UP_PASS);
  return { home, box, done: await runKbox(t, home, GRANT) };
}

const oneLine = (text: string): boolean => text.trim().split('\n').length === 1;

test('the pass travels only as the bearer header', async (t) => {
  const { box } = await against(t, refusal(409, 'slot_taken', { pending_approval_id: 'apr_AAAAAAAAAAAAAAAA' }));
  assert.equal(box.requests[0]?.authorization, `Bearer ${MADE_UP_PASS}`);
  assert.equal(box.requests[0]?.body.includes(MADE_UP_PASS), false);
});

test('a refusal is one line with the box code and what to do next', async (t) => {
  const { done } = await against(t, refusal(409, 'slot_taken', { pending_approval_id: 'apr_AAAAAAAAAAAAAAAA' }));
  assert.equal(done.status, 1);
  assert.ok(oneLine(done.stderr), done.stderr);
  assert.match(done.stderr, /slot_taken.*phone/);
});

test('an answer lost after sending is exit 3 and says the box may have acted', async (t) => {
  for (const answer of ['drop', 'proxy', { status: 201, json: { nonsense: true } }, refusal(500, 'internal')] as const) {
    const { done } = await against(t, answer);
    assert.equal(done.status, 3, `${JSON.stringify(answer)}: ${done.stderr}`);
    assert.match(done.stderr, /may have/i);
  }
});

test('a box that is not listening is exit 1 and nothing was sent', async (t) => {
  const home = await kboxHome(t);
  home.writePass('https://localhost:1', MADE_UP_PASS);
  const done = await runKbox(t, home, GRANT);
  assert.equal(done.status, 1);
  assert.match(done.stderr, /nothing was sent/i);
});

test('a certificate that does not name the host of the origin gets no request at all', async (t) => {
  const home = await kboxHome(t);
  const box = await fakeBox(t, home, () => refusal(409, 'conflict'));
  home.writePass(box.origin.replace('localhost', '127.0.0.1'), MADE_UP_PASS);
  const done = await runKbox(t, home, GRANT);
  assert.equal(done.status, 1);
  assert.match(done.stderr, /nothing was sent/i);
  assert.equal(box.requests.length, 0);
});

test('without a pass every verb that calls the box says to connect first', async (t) => {
  const home = await kboxHome(t);
  for (const args of [['status'], GRANT, ['propose', '{"kind":"demote","keyref":"a/b/C"}']]) {
    const done = await runKbox(t, home, args);
    assert.equal(done.status, 1, args[0]);
    assert.match(done.stderr, /kbox connect/);
  }
});

test('bad usage is exit 2 and help names every verb', async (t) => {
  const home = await kboxHome(t);
  for (const args of [[], ['frobnicate'], ['connect'], ['connect', '--box', 'http://x'], ['connect', '--box', 'https://x/path'], ['update', 'abc'], ['grant', 'only-one'], ['propose', '{'], ['status', '--what']]) {
    const done = await runKbox(t, home, args);
    assert.equal(done.status, 2, args.join(' '));
  }
  const help = await runKbox(t, home, ['help']);
  assert.equal(help.status, 0);
  for (const verb of ['connect', 'status', 'update', 'drill', 'add-key', 'propose', 'grant']) assert.match(help.stdout, new RegExp(`kbox ${verb}`));
});
