// vm-rehearsal: the owner's phone in two forms behind one interface. `browserPhone` is a real Chromium with a virtual passkey on the box's
// own pages; `softPhone` sends the same proofs without a browser, for a host whose browser queue is taken. Both go to port 8443.
import { readFileSync } from 'node:fs';
import { request } from 'node:https';
import { softApprover } from '../../test/kit/approver.ts';
import { challenges, newApproverBody, wire } from '../../test/support/approve-world.ts';
import { launchChromium } from '../../test/browser/cdp.ts';
import { Phone } from '../../test/browser/phone-run.ts';

export interface OwnersPhone {
  setUp(words: string, phrase: string): Promise<void>;
  openWindow(label: string): Promise<void>;
  /** Finds the card whose title holds `title` and approves it; `name` names the pictures. */
  approve(title: string, name: string): Promise<void>;
  /** The owner's phrase, which the box shows only to a phone it knows. */
  phrase(): Promise<string>;
  /** What the phone saw go wrong, for whoever reads a failure. */
  trouble(): Promise<string>;
  close(): Promise<void>;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const field = (o: unknown, name: string): string => {
  const value = isRecord(o) ? o[name] : undefined;
  if (typeof value !== 'string') throw new Error(`the box sent no ${name}`);
  return value;
};
const bytesOf = (b64u: string): Uint8Array => Uint8Array.from(Buffer.from(b64u, 'base64url'));

export async function browserPhone(domain: string, out: string): Promise<OwnersPhone> {
  const pages = `https://${domain}:8443`;
  const browser = await launchChromium(domain, 8443);
  const phone = await Phone.open(browser.cdp, out);
  const open = async (): Promise<void> => {
    await phone.goto(`${pages}/`);
    await phone.tap('#open');
    await phone.waitFor("!document.querySelector('#tools').hidden", 'the open app');
  };
  return {
    async setUp(words, phrase) {
      await phone.goto(`${pages}/setup`);
      await phone.fill('#code', words);
      await phone.fill('#phrase', phrase);
      await phone.shot('setup-filled');
      await phone.tap('#go');
      await phone.waitFor("document.querySelector('#status').textContent.includes('approves for the box')", 'the setup answer');
      await phone.shot('setup-done');
    },
    async openWindow(label) {
      await open();
      await phone.fill('#label', label);
      await phone.tap('#window');
      await phone.waitFor("document.querySelector('#status').textContent.includes('may enrol')", 'the enrol window');
      await phone.shot('enrol-window');
    },
    async approve(title, name) {
      await open();
      await phone.waitFor(`[...document.querySelectorAll('#queue h2')].some((h) => h.textContent.includes(${JSON.stringify(title)}))`, `a card "${title}"`);
      await phone.shot(`${name}-card`);
      await phone.tapCardButton(title, 'Approve');
      await phone.waitFor("document.querySelector('#status').textContent.startsWith('Approved.')", 'the approval');
      await phone.shot(`${name}-approved`);
    },
    async phrase() {
      await open();
      await phone.shot('app-open');
      return String(await phone.text('#phrase'));
    },
    async trouble() {
      await phone.shot('where-it-stopped');
      return JSON.stringify(phone.trouble).slice(0, 1500);
    },
    async close() {
      browser.cdp.close();
      await browser.stop();
    },
  };
}

interface Answer {
  readonly cookie: string;
  readonly json: unknown;
}

export function softPhone(domain: string, caFile: string): OwnersPhone {
  const rp = { rpId: domain, origin: `https://${domain}:8443` };
  const keys = softApprover();
  const ca = readFileSync(caFile);
  const call = (path: string, body?: unknown, cookie?: string): Promise<Answer> =>
    new Promise((done, failed) => {
      const bytes = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
      const headers = {
        host: `${domain}:8443`,
        origin: rp.origin,
        ...(bytes === undefined ? {} : { 'content-type': 'application/json', 'content-length': bytes.length }),
        ...(cookie === undefined ? {} : { cookie }),
      };
      const req = request({ host: '127.0.0.1', port: 8443, servername: domain, ca, path, method: bytes === undefined ? 'GET' : 'POST', headers, timeout: 60_000 }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('error', failed);
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          const status = res.statusCode ?? 0;
          if (status < 200 || status > 299) return failed(new Error(`${path} answered ${status}: ${text.slice(0, 300)}`));
          done({ cookie: (res.headers['set-cookie']?.[0] ?? '').split(';')[0] ?? '', json: JSON.parse(text) as unknown });
        });
      });
      req.on('timeout', () => req.destroy(new Error(`${path} did not answer in 60 s`)));
      req.on('error', failed);
      req.end(bytes);
    });
  const nonce = async (purpose: 'view' | 'op' | 'register'): Promise<Uint8Array> => bytesOf(field((await call(`/app/nonce?purpose=${purpose}`)).json, 'nonce_b64'));
  const view = async (): Promise<string> => {
    const n = await nonce('view');
    return (await call('/app/view', { proof: wire(n, keys.prove(challenges.view(n), rp)) })).cookie;
  };
  return {
    async setUp(words, phrase) {
      const n = await nonce('register');
      await call('/setup', { code: words, approver: newApproverBody(keys), proof: wire(n, keys.prove(challenges.register(n), rp)), phrase });
    },
    async openWindow(label) {
      const op = { kind: 'enrol_window_open', label };
      const n = await nonce('op');
      await call('/app/op', { op, proof: wire(n, keys.prove(challenges.op(op, n), rp)) });
    },
    async approve(title) {
      const queue = (await call('/app/queue', undefined, await view())).json;
      const items: readonly unknown[] = isRecord(queue) && Array.isArray(queue['approvals']) ? queue['approvals'] : [];
      const item = items.find((i) => field(i, 'title').includes(title));
      if (item === undefined) throw new Error(`no card "${title}" among ${items.length}`);
      const id = field(item, 'approval_id');
      const n = bytesOf(field(item, 'nonce_b64'));
      await call(`/app/approve/${id}`, { proof: wire(n, keys.prove(challenges.approval(id, bytesOf(field(item, 'digest_b64')), n), rp)) });
    },
    phrase: async () => field((await call('/app/queue', undefined, await view())).json, 'phrase'),
    trouble: () => Promise.resolve('no browser in this run'),
    close: () => Promise.resolve(),
  };
}
