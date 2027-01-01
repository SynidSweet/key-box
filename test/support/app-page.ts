// The phone app's front page in Node (KBOX-8, KBOX-12): `src/web/app.js` run against a fake `document`, `fetch` and passkey. The box is the
// function the test gives, asked by path. Importing this file does nothing; `openAppPage` installs the stubs for one test.
import type { TestContext } from 'node:test';
import { settle, waitUntil } from '../kit/index.ts';
import { FakeElement, define, defineApprover } from './fake-browser.ts';

export interface AppPage {
  /** The addresses the page went to. */
  readonly went: readonly string[];
  /** The cards of the list, each with its texts (heading and lines) and its buttons. */
  cards(): { readonly className: string; readonly texts: readonly string[]; readonly buttons: readonly FakeElement[] }[];
  status(): string;
  /** Clicks a button and waits until the page has run what follows. */
  click(button: FakeElement): Promise<void>;
}

const IDS = ['open', 'status', 'phrase', 'queue', 'tools', 'label', 'window', 'revoke', 'add-phone', 'new-phone', 'new-phone-words'] as const;

let pages = 0;

const textsOf = (card: FakeElement): string[] => card.children.filter((c): c is FakeElement => typeof c !== 'string' && c.tag !== 'button').map((c) => c.textContent || c.children.filter((x) => typeof x === 'string').join(''));

/** Loads a fresh instance of the app, taps Open and waits for the list. `box` answers each path; `/app/nonce` and `/app/view` are answered here. */
export async function openAppPage(t: TestContext, box: (path: string) => { readonly status: number; readonly json: unknown }): Promise<AppPage> {
  const elements = new Map<string, FakeElement>(IDS.map((id) => [id, new FakeElement()]));
  const went: string[] = [];
  const asked: string[] = [];
  const el = (id: (typeof IDS)[number]): FakeElement => elements.get(id) as FakeElement;
  define('document', { getElementById: (id: string) => elements.get(id) ?? null, createElement: (tag: string) => new FakeElement(tag) }, t);
  define('location', { hostname: 'box.example', hash: '', assign: (url: string) => void went.push(url) }, t);
  await defineApprover(t);
  define(
    'fetch',
    (path: string) => {
      asked.push(path);
      const reply = path.startsWith('/app/nonce') ? { status: 200, json: { nonce_b64: 'AAAA' } } : path === '/app/view' ? { status: 200, json: {} } : box(path);
      return Promise.resolve({ status: reply.status, ok: reply.status < 300, json: () => Promise.resolve(reply.json) });
    },
    t,
  );
  pages += 1;
  await import(`../../src/web/app.js?page=${pages}`);
  const click = async (button: FakeElement): Promise<void> => {
    for (const listener of button.listeners) listener();
    await settle();
    await settle();
  };
  await click(el('open'));
  await waitUntil(() => asked.includes('/app/view') && (el('status').textContent !== '' || el('queue').children.length > 0), 'the app to show its list');
  await settle();
  return {
    went,
    cards: () =>
      el('queue')
        .children.filter((c): c is FakeElement => typeof c !== 'string')
        .map((card) => ({ className: card.className, texts: textsOf(card), buttons: card.children.filter((c): c is FakeElement => typeof c !== 'string' && c.tag === 'button') })),
    status: () => el('status').textContent ?? '',
    click,
  };
}
