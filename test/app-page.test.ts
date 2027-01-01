// KBOX-8, KBOX-12: the phone app's front page, run in Node (test/support/app-page.ts). Both kinds of thing that wait are shown: approvals,
// and keys to be pasted, each with the way to its page.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { openAppPage } from './support/app-page.ts';

const APPROVAL = { approval_id: 'apr_1', kind: 'grant', title: 'Let laptop use a key', lines: ['One line.'], digest_b64: 'AAAA', nonce_b64: 'AAAA' };
const PASTE = { paste_id: 'apr_AAAAAAAAAAAAAAAA', title: 'Add a key on anthropic: ANTHROPIC_KEY' };

const boxWith = (approvals: readonly object[], pastes: readonly object[]) => (path: string) =>
  path === '/app/queue' ? { status: 200, json: { phrase: 'blue kettle', approvals } } : path === '/app/pastes' ? { status: 200, json: { pastes } } : { status: 404, json: {} };

test('KBOX-12 a waiting paste task is a card with its title and "Paste it", which leads to its page', async (t) => {
  const page = await openAppPage(t, boxWith([APPROVAL], [PASTE]));
  const [approval, paste] = page.cards();
  assert.deepEqual(approval?.buttons.map((b) => b.textContent), ['Approve', 'Deny']);
  assert.deepEqual([paste?.className, paste?.texts, paste?.buttons.map((b) => b.textContent)], ['card', [PASTE.title], ['Paste it']]);
  assert.equal(page.status(), '');
  assert.ok(paste?.buttons[0]);
  await page.click(paste.buttons[0]);
  assert.deepEqual(page.went, [`/paste.html#${PASTE.paste_id}`]);
});

test('KBOX-8 KBOX-12 with only a paste waiting the app does not say nothing waits', async (t) => {
  const page = await openAppPage(t, boxWith([], [PASTE]));
  assert.equal(page.cards().length, 1);
  assert.equal(page.status(), '');
});

test('KBOX-8 with neither kind waiting the app says nothing waits', async (t) => {
  const page = await openAppPage(t, boxWith([], []));
  assert.equal(page.cards().length, 0);
  assert.equal(page.status(), 'Nothing waits.');
});

test('KBOX-12 a failing paste list is shown as a failure, never as "Nothing waits."', async (t) => {
  const page = await openAppPage(t, (path) => (path === '/app/queue' ? { status: 200, json: { phrase: 'blue kettle', approvals: [] } } : { status: 503, json: { error: { message: 'Try again shortly.' } } }));
  assert.equal(page.status(), 'Try again shortly.');
});

test('KBOX-8 KBOX-12 a failing paste list does not hide the approvals: an update that could repair the box can still be approved', async (t) => {
  const page = await openAppPage(t, (path) => (path === '/app/queue' ? { status: 200, json: { phrase: 'blue kettle', approvals: [APPROVAL] } } : { status: 503, json: { error: { message: 'Try again shortly.' } } }));
  assert.deepEqual(page.cards().map((c) => c.texts[0]), [APPROVAL.title]);
  assert.equal(page.status(), 'Try again shortly.');
});

test('KBOX-7 a request of a later version is a card with its title and no buttons', async (t) => {
  const page = await openAppPage(t, (path) => (path === '/app/queue' ? { status: 200, json: { phrase: 'blue kettle', approvals: [], unreadable: [{ title: 'Set the daily ceiling of laptop' }] } } : { status: 200, json: { pastes: [] } }));
  const [card] = page.cards();
  assert.equal(card?.texts[0], 'Set the daily ceiling of laptop');
  assert.match(card?.texts[1] ?? '', /later version/);
  assert.deepEqual(card?.buttons, []);
  assert.equal(page.status(), '');
});
