// KBOX-49, KBOX-20: registering a phone, `src/web/register.js` run in Node. The box takes up to 155 s to accept a phone, and a phone changes
// its network in that time: the answer is then lost while the box has the phone. A second press that made new keys would replace the
// accepted ones, and the owner would be locked out of the box that was just set up (seen in the emulated machine, 2027-01-01).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { FakeElement, define, defineNewPhone } from './support/fake-browser.ts';
import type { NewPhone } from './support/fake-browser.ts';

/** What the box does with one call: an answer, or none. */
type Reply = { readonly status: number; readonly json: unknown } | 'lost';

const DONE = 'This phone approves for the box now.';
/** The credential id the fake phone gives the passkey it makes as its n-th. */
const passkey = (n: number): string => Buffer.alloc(16, n).toString('base64url');
const refusal = (status: number, message: string): Reply => ({ status, json: { error: { message } } });
const ACCEPTED: Reply = { status: 201, json: { approver_id: 'a' } };

interface Page {
  /** Presses the button (or the one of another route) and waits until the page has said how it ended. */
  press(route?: '/recover/register'): Promise<string>;
  /** How many passkeys this phone has made. */
  readonly made: () => number;
  /** The credential id of the approver the phone holds. */
  readonly held: () => unknown;
  readonly sent: readonly string[];
}

let pages = 0;

/** Loads a fresh page (its memory is its own) on `phone`, whose storage lasts over a reload. */
async function openPage(t: TestContext, path: '/setup' | '/recover', box: (path: string) => Reply, phone: NewPhone = defineNewPhone(t), phrase = 'blue kettle'): Promise<Page> {
  const elements = new Map(['go', 'status', 'code', 'phrase'].map((id) => [id, new FakeElement()] as const));
  const sent: string[] = [];
  define('document', { getElementById: (id: string) => elements.get(id) ?? null, createElement: (tag: string) => new FakeElement(tag) }, t);
  define('location', { hostname: 'box.example', hash: '', assign: () => undefined }, t);
  (elements.get('phrase') as FakeElement).value = phrase;
  const fetched = (target: string): Promise<unknown> => {
    sent.push(target);
    const reply = target.startsWith('/app/nonce') ? { status: 200, json: { nonce_b64: 'AAAA' } } : box(target);
    return reply === 'lost' ? Promise.reject(new TypeError('Failed to fetch')) : Promise.resolve({ status: reply.status, ok: reply.status < 300, json: () => Promise.resolve(reply.json) });
  };
  define('fetch', fetched, t);
  pages += 1;
  const { register } = (await import(`../src/web/register.js?page=${pages}`)) as { register: (path: string, button: string, done: string) => Promise<void> };
  return {
    press: async (route) => {
      await register(route ?? path, 'go', route === undefined ? DONE : 'This phone waits for an approver.');
      // (The other route has its own button on the page; here it shares this one.)
      if (route === undefined) assert.equal(elements.get('go')?.disabled, false, 'the button can be pressed again');
      return elements.get('status')?.textContent ?? '';
    },
    made: phone.made,
    held: () => (phone.held() as { credentialId?: unknown } | undefined)?.credentialId,
    sent,
  };
}


for (const path of ['/setup', '/recover'] as const) {
  test(`KBOX-49 KBOX-20 an answer of ${path} that is lost after the box took the phone: the next press finds that out and keeps the accepted keys`, async (t) => {
    const page = await openPage(t, path, (target) => (target === '/app/view' ? { status: 200, json: {} } : 'lost'));
    const first = await page.press();
    assert.match(first, /may have taken this phone/);
    assert.match(first, /press the button again/i);
    assert.equal(await page.press(), DONE);
    assert.equal(page.made(), 1, 'no second passkey');
    assert.equal(page.held(), passkey(1));
    assert.equal(page.sent.filter((target) => target === path).length, 1, 'registered once');
  });
}

test('KBOX-49 while the box may still be taking the phone a press makes no new keys; once it cannot be any more, the phone registers anew', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  let answers = false;
  const page = await openPage(t, '/setup', (target) => (target === '/app/view' ? refusal(403, 'not known') : answers ? { status: 201, json: { approver_id: 'a' } } : 'lost'));
  await page.press();
  answers = true;
  t.mock.timers.tick(159_000);
  assert.match(await page.press(), /does not know this phone yet.* 1 second/);
  assert.equal(page.made(), 1);
  t.mock.timers.tick(1_000);
  assert.equal(await page.press(), DONE);
  assert.equal(page.made(), 2);
});

test('KBOX-49 KBOX-20 a reload, or a tab the phone has thrown away, does not forget a lost answer: the accepted keys stay', async (t) => {
  const phone = defineNewPhone(t);
  const box = (target: string): Reply => (target === '/app/view' ? { status: 200, json: {} } : 'lost');
  await (await openPage(t, '/recover', box, phone)).press();
  const reloaded = await openPage(t, '/recover', box, phone);
  assert.equal(await reloaded.press(), DONE);
  assert.equal(phone.made(), 1);
  // Settled: a recovery the owner starts later, for a reason of their own, registers anew.
  const later = await openPage(t, '/recover', (target) => (target === '/recover' ? { status: 201, json: { approver_id: 'b' } } : { status: 200, json: {} }), phone);
  assert.equal(await later.press(), DONE);
  assert.equal(phone.made(), 2);
});

test('KBOX-20 after a lost recovery the other button replaces no keys either, and says what is true', async (t) => {
  const page = await openPage(t, '/recover', (target) => (target === '/app/view' ? { status: 200, json: {} } : 'lost'));
  await page.press();
  const words = await page.press('/recover/register');
  assert.match(words, /already approves for the box/);
  assert.equal(page.made(), 1);
});

test('KBOX-20 the keys of a phone that approves are replaced only when the box has the new ones: not by a prompt turned away, refused words or a lost answer', async (t) => {
  const phone = defineNewPhone(t);
  assert.equal(await (await openPage(t, '/setup', () => ACCEPTED, phone)).press(), DONE);
  const replies: Reply[] = [refusal(403, 'These words are not the ones on the screen.'), 'lost'];
  const recovery = await openPage(t, '/recover', (target) => (target === '/app/view' ? refusal(403, 'not known') : (replies.shift() ?? 'lost')), phone);
  phone.cancelPrompt();
  assert.equal(await recovery.press(), 'The prompt was turned away.');
  assert.equal(recovery.held(), passkey(1));
  assert.equal(await recovery.press(), 'These words are not the ones on the screen.');
  assert.equal(recovery.held(), passkey(1));
  assert.match(await recovery.press(), /may have taken this phone/);
  assert.equal(recovery.held(), passkey(1));
  assert.equal(phone.made(), 4);
  const later = await openPage(t, '/recover', (target) => (target === '/app/view' ? { status: 200, json: {} } : 'lost'), phone);
  assert.equal(await later.press(), DONE);
  assert.equal(later.held(), passkey(4), 'the box had the last ones');
});

test('KBOX-49 one press too many after the phone is set up costs nothing: the box refuses it and the phone keeps its keys', async (t) => {
  const replies: Reply[] = [ACCEPTED, refusal(404, 'There is nothing here.')];
  const page = await openPage(t, '/setup', () => replies.shift() ?? 'lost');
  assert.equal(await page.press(), DONE);
  assert.equal(await page.press(), 'There is nothing here.');
  assert.equal(page.held(), passkey(1));
});

test('KBOX-53 a phone that joins only waits: keys it approves with stay its own, and a new phone offers the waiting ones', async (t) => {
  const waiting: Reply = { status: 201, json: { status: 'pending', fingerprint: 'six words to compare with here' } };
  const fresh = defineNewPhone(t);
  const joining = await openPage(t, '/recover', () => waiting, fresh);
  assert.match(await joining.press('/recover/register'), /six words to compare/);
  const { storedApprover } = (await import('../src/web/webauthn-client.js')) as { storedApprover: () => Promise<{ credentialId: string } | undefined> };
  assert.equal((await storedApprover())?.credentialId, passkey(1));

  const phone = defineNewPhone(t);
  assert.equal(await (await openPage(t, '/setup', () => ACCEPTED, phone)).press(), DONE);
  const again = await openPage(t, '/recover', () => waiting, phone);
  assert.match(await again.press('/recover/register'), /six words to compare/);
  assert.equal(again.held(), passkey(1));
  assert.equal((await storedApprover())?.credentialId, passkey(1));
});

test('KBOX-20 KBOX-53 the other button, pressed while a registration runs, makes nothing and takes nothing from it', async (t) => {
  const page = await openPage(t, '/recover', (target) => (target === '/recover' ? ACCEPTED : refusal(403, 'not those words')));
  const running = page.press();
  await page.press('/recover/register');
  assert.equal(await running, DONE);
  assert.equal(page.made(), 1);
  assert.equal(page.held(), passkey(1));
});

test('KBOX-49 when the passkey of a lost try is gone, the phone says so and starts anew at the next press, after the box can no longer have taken it', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const phone = defineNewPhone(t);
  let answers = false;
  const page = await openPage(t, '/setup', () => (answers ? ACCEPTED : 'lost'), phone);
  await page.press();
  answers = true;
  phone.cancelPrompt();
  assert.equal(await page.press(), 'The prompt was turned away.', 'while the box may still take it, nothing but the prompt\'s own words');
  t.mock.timers.tick(160_000);
  phone.cancelPrompt();
  assert.match(await page.press(), /passkey of the earlier try was not used/);
  assert.equal(page.made(), 1);
  phone.cancelPrompt();
  // The second time the prompt fails the phone goes on and makes new keys.
  assert.equal(await page.press(), DONE);
  assert.equal(page.made(), 2);
});

test('KBOX-49 a prompt left open for long proves nothing: the box refuses an old nonce too, so its refusal then drops no keys', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  const phone = defineNewPhone(t);
  let fresh = false;
  const page = await openPage(t, '/setup', (target) => (target === '/app/view' ? (fresh ? { status: 200, json: {} } : refusal(403, 'proof refused')) : 'lost'), phone);
  await page.press();
  t.mock.timers.tick(160_000);
  phone.duringPrompt(() => t.mock.timers.tick(11 * 60_000));
  assert.match(await page.press(), /took too long/);
  fresh = true;
  assert.equal(await page.press(), DONE);
  assert.equal(page.made(), 1);
});

test('KBOX-49 KBOX-20 KBOX-53 words the box does not accept are answered in words that say what to do', async (t) => {
  const refused = (code: string): Reply => ({ status: 403, json: { error: { message: 'This token may not do that.', detail: { code } } } });
  assert.match(await (await openPage(t, '/setup', () => refused('root_refused'))).press(), /did not accept these twelve words. Compare them with its screen/);
  assert.match(await (await openPage(t, '/recover', () => refused('root_refused'))).press(), /did not accept these twelve words. Compare them with its screen/);
  assert.match(await (await openPage(t, '/recover', () => refused('code_refused'))).press('/recover/register'), /did not accept these words. Compare them with the other phone/);
});

test('KBOX-49 a phone whose clock is set back after a lost answer waits no longer than the box can take', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 1_800_000_000_000 });
  let answers = false;
  const page = await openPage(t, '/setup', (target) => (target === '/app/view' ? refusal(403, 'not known') : answers ? ACCEPTED : 'lost'));
  await page.press();
  answers = true;
  t.mock.timers.setTime(1_700_000_000_000);
  assert.match(await page.press(), /in 160 seconds/);
  t.mock.timers.tick(160_000);
  assert.equal(await page.press(), DONE);
});

test('KBOX-53 a phone that joins and loses the answer is told to have the request denied, since it cannot show the words to compare', async (t) => {
  const page = await openPage(t, '/recover', () => 'lost');
  assert.match(await page.press('/recover/register'), /other phone shows a request, deny it/);
});

test('KBOX-49 a phrase the box would refuse is refused on the page, in words, before a passkey is made', async (t) => {
  for (const phrase of ['', 'blå kittel', 'x'.repeat(65)]) {
    const page = await openPage(t, '/setup', () => ({ status: 201, json: { approver_id: 'a' } }), defineNewPhone(t), phrase);
    assert.match(await page.press(), /phrase.*a to z/i, JSON.stringify(phrase));
    assert.equal(page.made(), 0);
  }
});

test('KBOX-22 KBOX-49 a phone whose notification service the box does not know is set up, and told that it gets no notifications', async (t) => {
  const page = await openPage(t, '/setup', () => ({ status: 201, json: { approver_id: 'a', notifications: 'refused' } }));
  const words = await page.press();
  assert.ok(words.startsWith(DONE), words);
  assert.match(words, /notifications are off/i);
});

test('KBOX-49 with the connection still gone, or the box in trouble, a press after a lost answer changes nothing and says so', async (t) => {
  let view: Reply = 'lost';
  const page = await openPage(t, '/setup', (target) => (target === '/app/view' ? view : 'lost'));
  await page.press();
  assert.match(await page.press(), /No answer from the box/);
  view = refusal(503, 'Try again shortly.');
  assert.equal(await page.press(), 'Try again shortly.');
  assert.equal(page.made(), 1);
  view = { status: 200, json: {} };
  assert.equal(await page.press(), DONE);
  assert.equal(page.made(), 1);
});

test('KBOX-49 a refusal is an answer: the box\'s words are shown, and the next press registers anew', async (t) => {
  const replies: Reply[] = [refusal(403, 'These words are not the ones on the screen.'), { status: 201, json: { approver_id: 'a' } }];
  const page = await openPage(t, '/setup', (target) => (target === '/setup' ? (replies.shift() ?? 'lost') : refusal(404, 'no such page')));
  assert.equal(await page.press(), 'These words are not the ones on the screen.');
  assert.equal(await page.press(), DONE);
  assert.equal(page.made(), 2);
  assert.equal(page.sent.includes('/app/view'), false);
});
