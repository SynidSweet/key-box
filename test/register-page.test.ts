// KBOX-49, KBOX-20: registering a phone, `src/web/register.js` run in Node. The box takes up to 155 s to accept a phone, and a phone changes
// its network in that time: the answer is then lost while the box has the phone. A second press that made new keys would replace the
// accepted ones, and the owner would be locked out of the box that was just set up (seen in the emulated machine, 2027-01-01).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { FakeElement, define, defineNewPhone } from './support/fake-browser.ts';

const DONE = 'This phone approves for the box now.';

/** What the box does with one call: an answer, or none. */
type Reply = { readonly status: number; readonly json: unknown } | 'lost';

interface Page {
  /** Presses the button and waits until the page has said how it ended. */
  press(): Promise<string>;
  /** How many passkeys this phone has made. */
  readonly made: () => number;
  /** The approver record the phone holds. */
  readonly held: () => unknown;
  readonly sent: readonly string[];
}

let pages = 0;

async function openPage(t: TestContext, path: '/setup' | '/recover', box: (path: string) => Reply): Promise<Page> {
  const elements = new Map(['go', 'status', 'code', 'phrase'].map((id) => [id, new FakeElement()] as const));
  const sent: string[] = [];
  define('document', { getElementById: (id: string) => elements.get(id) ?? null, createElement: (tag: string) => new FakeElement(tag) }, t);
  define('location', { hostname: 'box.example', hash: '', assign: () => undefined }, t);
  const phone = defineNewPhone(t);
  const fetched = (target: string): Promise<unknown> => {
    sent.push(target);
    const reply = target.startsWith('/app/nonce') ? { status: 200, json: { nonce_b64: 'AAAA' } } : box(target);
    return reply === 'lost' ? Promise.reject(new TypeError('Failed to fetch')) : Promise.resolve({ status: reply.status, ok: reply.status < 300, json: () => Promise.resolve(reply.json) });
  };
  define('fetch', fetched, t);
  pages += 1;
  const { register } = (await import(`../src/web/register.js?page=${pages}`)) as { register: (path: string, button: string, done: string) => Promise<void> };
  return {
    press: async () => {
      await register(path, 'go', DONE);
      assert.equal(elements.get('go')?.disabled, false, 'the button can be pressed again');
      return elements.get('status')?.textContent ?? '';
    },
    made: phone.made,
    held: phone.held,
    sent,
  };
}

const refusal = (status: number, message: string): Reply => ({ status, json: { error: { message } } });

for (const path of ['/setup', '/recover'] as const) {
  test(`KBOX-49 KBOX-20 an answer of ${path} that is lost after the box took the phone: the next press finds that out and keeps the accepted keys`, async (t) => {
    const page = await openPage(t, path, (target) => (target === '/app/view' ? { status: 200, json: {} } : 'lost'));
    const first = await page.press();
    assert.match(first, /may have taken this phone/);
    assert.match(first, /press the button again/i);
    const accepted = page.held();
    assert.equal(await page.press(), DONE);
    assert.equal(page.made(), 1, 'no second passkey');
    assert.equal(page.held(), accepted);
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
