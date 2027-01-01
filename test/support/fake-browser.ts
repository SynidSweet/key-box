// The browser the phone pages' code meets, faked for Node (`paste-page.ts`, `app-page.ts`): elements, and the globals installed for one test
// with a real device key, so a page's own proof path runs. Importing this file does nothing.
import type { TestContext } from 'node:test';

/** The few members of a page element the page's code uses. */
export class FakeElement {
  readonly tag: string;
  textContent: string | null = '';
  hidden = false;
  disabled = false;
  value = '';
  className = '';
  children: (FakeElement | string)[] = [];
  readonly attributes = new Map<string, string>();
  readonly listeners: (() => void)[] = [];
  append(...nodes: (FakeElement | string)[]): void {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes: (FakeElement | string)[]): void {
    this.children = nodes;
  }
  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }
  constructor(tag = '') {
    this.tag = tag;
  }
  addEventListener(_type: string, listener: () => void): void {
    this.listeners.push(listener);
  }
}

const bytes = (n: number): ArrayBuffer => new Uint8Array(n).buffer;

export function define(name: string, value: unknown, t: TestContext): void {
  const before = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
  t.after(() => {
    if (before === undefined) Reflect.deleteProperty(globalThis, name);
    else Object.defineProperty(globalThis, name, before);
  });
}

/** A fake of the browser's IndexedDB holding the one approver record the page's proof reads. */
function indexedDbHolding(record: unknown): unknown {
  return {
    open() {
      const request = { result: undefined as unknown, error: null, onsuccess: null as (() => void) | null, onerror: null, onupgradeneeded: null };
      const db = {
        transaction: () => ({
          objectStore: () => ({
            get() {
              const get = { result: record, error: null, onsuccess: null as (() => void) | null, onerror: null };
              queueMicrotask(() => get.onsuccess?.());
              return get;
            },
          }),
        }),
      };
      queueMicrotask(() => {
        request.result = db;
        request.onsuccess?.();
      });
      return request;
    },
  };
}

/** The globals every page's proof path reads: the approver record in IndexedDB, with a real device key, and a passkey that always answers. */
export async function defineApprover(t: TestContext): Promise<void> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  define('indexedDB', indexedDbHolding({ credentialId: 'AAAA', deviceKey: pair.privateKey }), t);
  define('navigator', { credentials: { get: () => Promise.resolve({ response: { authenticatorData: bytes(37), clientDataJSON: bytes(8), signature: bytes(8) } }) } }, t);
}
