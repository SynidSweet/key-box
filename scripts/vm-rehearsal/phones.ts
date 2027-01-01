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
  const says = (words: string): string => `document.querySelector('#status').textContent.includes(${JSON.stringify(words)})`;
  // On a host where containers come and go the browser drops its open connections now and then ("network changed"), as a phone does that
  // leaves the Wi-Fi. The page then says what to do, and this does it, as the owner would.
  const BROKEN = `/No answer from the box|answer was lost|not know this phone yet/.test(document.querySelector('#status').textContent)`;
  const TRIES = 5;
  const again = async (tries: number, what: string, pauseMs: number): Promise<void> => {
    console.log(`       the phone, ${what}: ${String(await phone.text('#status'))}`);
    if (tries >= TRIES) throw new Error(`${what}: the connection broke ${TRIES} times`);
    await new Promise((resolve) => setTimeout(resolve, pauseMs));
  };
  const open = async (): Promise<void> => {
    const opened = "!document.querySelector('#tools').hidden";
    for (let tries = 1; ; tries += 1) {
      await phone.goto(`${pages}/`);
      if ((await phone.eval("document.querySelector('#open') !== null")) === true) {
        await phone.tap('#open');
        await phone.waitFor(`${opened} || ${BROKEN}`, 'the open app');
        if ((await phone.eval(opened)) === true) return;
      }
      await again(tries, 'opening the app', 3_000);
    }
  };
  return {
    async setUp(words, phrase) {
      const done = says('approves for the box');
      await phone.goto(`${pages}/setup`);
      await phone.fill('#code', words);
      await phone.fill('#phrase', phrase);
      await phone.shot('setup-filled');
      for (let tries = 1; ; tries += 1) {
        await phone.tap('#go');
        await phone.waitFor(`${done} || ${BROKEN}`, 'the setup answer');
        if ((await phone.eval(done)) === true) break;
        await again(tries, 'setting up', 30_000);
      }
      await phone.shot('setup-done');
    },
    async openWindow(label) {
      for (let tries = 1; ; tries += 1) {
        await open();
        await phone.fill('#label', label);
        await phone.tap('#window');
        await phone.waitFor(`${says('may enrol')} || ${BROKEN}`, 'the enrol window');
        if ((await phone.eval(says('may enrol'))) === true) break;
        await again(tries, 'opening the window', 3_000);
      }
      await phone.shot('enrol-window');
    },
    async approve(title, name) {
      const card = `[...document.querySelectorAll('#queue h2')].some((h) => h.textContent.includes(${JSON.stringify(title)}))`;
      await open();
      await phone.waitFor(card, `a card "${title}"`);
      await phone.shot(`${name}-card`);
      for (let tries = 1; ; tries += 1) {
        await phone.tapCardButton(title, 'Approve');
        await phone.waitFor(`${says('Approved.')} || ${BROKEN}`, 'the approval');
        if ((await phone.eval(says('Approved.'))) === true) break;
        await again(tries, 'approving', 3_000);
        await open();
        if ((await phone.eval(card)) !== true) break; // the box had taken it
      }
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
