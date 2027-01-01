// A phone paste page in Node (KBOX-12, KBOX-69): `src/web/paste.js` run against stubbed `document`, `fetch`, `location`, `indexedDB` and
// `navigator.credentials`, with a real device key, so the page's own proof path runs. The box is a function the test gives: the page's requests go
// to it and its answers come back. Importing this file does nothing; `openPastePage` installs the stubs and `t.after` removes them.
import type { TestContext } from 'node:test';
import { settle, waitUntil } from '../kit/index.ts';
import { FakeElement, define, defineApprover } from './fake-browser.ts';

export { FakeElement };

export interface BoxRequest {
  readonly method: string;
  readonly path: string;
  readonly body: unknown;
}
export interface BoxReply {
  readonly status: number;
  readonly json: unknown;
}
/** What the box answers to one request of the page. */
export type Box = (request: BoxRequest) => BoxReply;

const IDS = ['phrase', 'words', 'one', 'hint-row', 'hint', 'value', 'send', 'use-spare', 'spares', 'spare-fields', 'add-field', 'send-spares', 'finish', 'status'] as const;
type PageId = (typeof IDS)[number];

/** One spare field as the page built it: its masked input and the place for the box's reason. */
export interface SpareField {
  readonly input: FakeElement;
  readonly reason: FakeElement;
}

export interface PastePage {
  readonly requests: BoxRequest[];
  /** The page's element with this id. */
  el(id: PageId): FakeElement;
  /** The spare fields built so far, in page order. */
  spareFields(): SpareField[];
  /** The text of the status line. */
  status(): string;
  /** Clicks the button and waits until the box has answered `answers` more requests and the page has run what follows. */
  click(id: PageId, answers: number): Promise<void>;
}

/** The task as the box sends it: `values_max` makes it a spare task. */
export function task(extra: { values_max?: number } = {}): Record<string, unknown> {
  return { paste_id: 'task1', title: 'Paste a key', lines: ['One line.'], phrase: 'blue-otter-nine', digest_b64: 'AAAA', nonce_b64: 'AAAA', ...extra };
}

let pages = 0;

/** Loads a fresh instance of the page (its state is per instance) against `box`, with the task id in the address; waits for its first render. */
export async function openPastePage(t: TestContext, box: Box): Promise<PastePage> {
  const requests: BoxRequest[] = [];
  const elements = new Map<string, FakeElement>(IDS.map((id) => [id, new FakeElement()]));
  let answered = 0;
  define('document', { getElementById: (id: string) => elements.get(id) ?? null, createElement: () => new FakeElement() }, t);
  define('location', { hostname: 'box.example', hash: '#task1' }, t);
  await defineApprover(t);
  define(
    'fetch',
    (path: string, init?: { method?: string; body?: string }) => {
      const request: BoxRequest = { method: init?.method ?? 'GET', path, body: init?.body === undefined ? undefined : (JSON.parse(init.body) as unknown) };
      requests.push(request);
      const reply = box(request);
      answered += 1;
      return Promise.resolve({ status: reply.status, ok: reply.status >= 200 && reply.status < 300, json: () => Promise.resolve(reply.json) });
    },
    t,
  );
  pages += 1;
  await import(`../../src/web/paste.js?page=${pages}`);
  await waitUntil(() => answered >= 1, 'the page to ask the box for its task');
  await settle();
  const el = (id: PageId): FakeElement => elements.get(id) as FakeElement;
  return {
    requests,
    el,
    spareFields: () =>
      el('spare-fields')
        .children.filter((c): c is FakeElement => typeof c !== 'string')
        .map((label) => {
          const [input, reason] = label.children;
          return { input: input as FakeElement, reason: reason as FakeElement };
        }),
    status: () => el('status').textContent ?? '',
    async click(id, answers) {
      const target = answered + answers;
      for (const listener of el(id).listeners) listener();
      await waitUntil(() => answered >= target, `the box to answer ${answers} request(s) after a click on #${id}`);
      await settle();
      await settle();
    },
  };
}
