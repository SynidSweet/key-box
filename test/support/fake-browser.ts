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

export interface NewPhone {
  /** How many passkeys it has made. */
  readonly made: () => number;
  /** The record of the approver it is, in its storage. */
  readonly held: () => unknown;
  /** The owner turns the next passkey prompt away. */
  cancelPrompt(): void;
  /** Runs while the next passkey prompt is open. */
  duringPrompt(run: () => void): void;
}

/** A phone that holds no approver yet: it makes passkeys and keeps the record a page puts into its storage. */
export function defineNewPhone(t: TestContext): NewPhone {
  let made = 0;
  let cancelled = false;
  let during: () => void = () => undefined;
  const held = new Map<string, unknown>();
  /** An IndexedDB request that succeeds with `result` in the next microtask. */
  const done = (result: unknown): object => {
    const request = { result, error: null, onsuccess: null as (() => void) | null, onerror: null, onupgradeneeded: null };
    queueMicrotask(() => request.onsuccess?.());
    return request;
  };
  const store = {
    get: (key: string) => done(held.get(key)),
    put: (value: unknown, key: string) => {
      held.set(key, value);
      return done(undefined);
    },
  };
  define('indexedDB', { open: () => done({ transaction: () => ({ objectStore: () => store }) }) }, t);
  const create = (): Promise<unknown> => {
    made += 1;
    // rpIdHash(32) flags(1, attested) counter(4) aaguid(16) length(2) credential id(16) COSE key(77)
    const data = new Uint8Array(37 + 16 + 2 + 16 + 77);
    data[32] = 0x45;
    data[54] = 16;
    data.fill(made, 55, 71);
    return Promise.resolve({ response: { getAuthenticatorData: () => data.buffer } });
  };
  const get = (): Promise<unknown> => {
    during();
    during = () => undefined;
    if (!cancelled) return Promise.resolve({ response: { authenticatorData: bytes(37), clientDataJSON: bytes(8), signature: bytes(8) } });
    cancelled = false;
    return Promise.reject(new Error('The prompt was turned away.'));
  };
  define('navigator', { credentials: { create, get } }, t);
  return {
    made: () => made,
    held: () => held.get('me'),
    cancelPrompt: () => {
      cancelled = true;
    },
    duringPrompt: (run) => {
      during = run;
    },
  };
}
