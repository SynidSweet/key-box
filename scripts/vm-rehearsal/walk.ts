// vm-rehearsal: the evening at the Pi, played against the emulated machine of rehearse.sh once it shows the Tailscale code: the stand-in
// takes over, the owner's phone (a real Chromium with a virtual passkey) sets the box up from the words on its screen, this machine gets its
// control pass through `kbox`, a real update is approved and installed, a broken one is approved and rolled back, and the box restarts.
// Run on the docker host: node scripts/vm-rehearsal/walk.ts <dir of rehearse.sh> <bare repository> <good update commit> <drill commit> <out>
// It prints one line for each step seen, and exits non-zero at the first that did not happen.
import { execFileSync, spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { mkdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { launchChromium } from '../../test/browser/cdp.ts';
import { Phone } from '../../test/browser/phone-run.ts';

const LABEL = 'rehearsal-control';
const PHRASE = 'blue kettle';
const [dirArg, repoArg, good, drill, outArg] = process.argv.slice(2);
if (dirArg === undefined || repoArg === undefined || good === undefined || drill === undefined || outArg === undefined) {
  throw new Error('usage: walk.ts <rehearsal dir> <bare repository> <good commit> <drill commit> <out dir>');
}
const dir = resolve(dirArg);
const repo = resolve(repoArg);
const out = resolve(outArg);
const tree = resolve(import.meta.dirname, '../..');
const domain = readFileSync(join(dir, 'domain'), 'utf8').trim();
const pages = `https://${domain}:8443`;

const nap = (ms: number): Promise<void> => new Promise((done) => void setTimeout(done, ms));
const started = Date.now();
const seen = (what: string): void => console.log(`[${String(Math.round((Date.now() - started) / 1000)).padStart(4)} s] SEEN ${what}`);

/** One command as root in the guest; its output. A failing command throws with its output. */
const guest = (command: string): string => execFileSync('docker', ['exec', 'kbreh', 'python3', '/in/guest.py', command], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
const monitor = (command: string): string => execFileSync('docker', ['exec', 'kbreh', 'sh', '-c', `echo '${command}' | socat -t5 - UNIX-CONNECT:/work/mon`], { encoding: 'utf8' });
/** The text on tty1, line by line as it is laid out. */
const screen = (): string => guest('fold -w "$(stty -F /dev/tty1 size | cut -d" " -f2)" /dev/vcs1 | sed "s/ *$//"');

/** Asks until the answer holds; a throw while the machine restarts counts as "not yet". The last answer is in the error. */
async function until<T>(what: string, minutes: number, ask: () => T | undefined): Promise<T> {
  const end = Date.now() + minutes * 60_000;
  let last = '';
  for (;;) {
    try {
      const answer = ask();
      if (answer !== undefined) return answer;
      last = 'no';
    } catch (error) {
      last = error instanceof Error ? error.message : String(error);
    }
    if (Date.now() > end) throw new Error(`not seen in ${minutes} min: ${what}; last answer: ${last.slice(0, 600)}`);
    await nap(5_000);
  }
}

function picture(name: string): void {
  monitor(`screendump /work/${name}.png -f png`);
  execFileSync('docker', ['cp', `kbreh:/work/${name}.png`, join(out, `${name}.png`)], { stdio: 'ignore' });
}

/** `kbox` in a container of its own, its folder kept between calls, the box's name sent to the published port. */
const kboxArgs = (args: readonly string[]): string[] => [
  'run', '--rm', '--user', `${process.getuid?.() ?? 0}:${process.getgid?.() ?? 0}`, '--network', 'host', '--add-host', `${domain}:127.0.0.1`, '-v', `${tree}:/tree:ro`, '-v', `${repo}:/repo:ro`, '-v', `${join(out, 'kbox')}:/kbox`, '-v', `${join(dir, 'seed/ca.crt')}:/ca.crt:ro`,
  '-e', 'NODE_EXTRA_CA_CERTS=/ca.crt', '-e', 'KBOX_HOME=/kbox', '-e', 'GIT_CONFIG_COUNT=1', '-e', 'GIT_CONFIG_KEY_0=safe.directory', '-e', 'GIT_CONFIG_VALUE_0=*', 'node:24', 'node', '/tree/scripts/kbox.ts', ...args,
];
interface Running { readonly child: ChildProcess; text: string; readonly ended: Promise<number> }
function kbox(...args: string[]): Running {
  const child = spawn('docker', kboxArgs(args), { stdio: ['ignore', 'pipe', 'pipe'] });
  const running: Running = { child, text: '', ended: new Promise((done) => child.once('close', (code) => done(code ?? -1))) };
  for (const stream of [child.stdout, child.stderr]) stream.on('data', (chunk: Buffer) => { running.text += chunk.toString('utf8'); process.stdout.write(`       kbox ${args[0] ?? ''}: ${chunk.toString('utf8')}`); });
  return running;
}
async function kboxDone(expected: number, ...args: string[]): Promise<string> {
  const run = kbox(...args);
  const code = await run.ended;
  if (code !== expected) throw new Error(`kbox ${args.join(' ')} ended with ${code}, expected ${expected}`);
  return run.text;
}

const release = (): string => guest('basename "$(readlink -f /opt/keybox/current)"').trim();
const isReady = (): true | undefined => (screen().includes('Key box ready.') && guest('systemctl is-active kb-ready.service').trim() === 'active' ? true : undefined);

/** The phone opens the app, finds the card and approves it. */
async function approve(phone: Phone, heading: string, name: string): Promise<void> {
  await phone.goto(`${pages}/`);
  await phone.tap('#open');
  await phone.waitFor(`[...document.querySelectorAll('#queue h2')].some((h) => h.textContent.includes(${JSON.stringify(heading)}))`, `a card "${heading}"`);
  await phone.shot(`${name}-card`);
  await phone.tapCardButton(heading, 'Approve');
  await phone.waitFor("document.querySelector('#status').textContent.startsWith('Approved.')", 'the approval');
  await phone.shot(`${name}-approved`);
}

async function walk(phone: Phone): Promise<void> {
  const first = readFileSync(join(dir, 'hash'), 'utf8').trim();
  // Started again on a machine where the stand-in already runs, the walk goes on from "ready".
  if (guest('systemctl is-active kbh-tailscaled.service || true').trim() !== 'active') {
    await until('the Tailscale code on the screen', 90, () => (/login\.tailscale\.com/.test(screen()) ? true : undefined));
    picture('screen-tailscale-code');
    seen('the Tailscale code on the screen');
    guest(`sh /opt/kbh/standin-on.sh ${domain}`);
  }
  await until('"Key box ready."', 20, isReady);
  seen('name, certificate and "Key box ready."');
  const words = await until('the twelve words', 5, () => /code: ((?:[a-z]+ ){11}[a-z]+)/.exec(screen().replaceAll('\n', ' ').replace(/ +/g, ' '))?.[1]);
  picture('screen-setup-words');
  seen('the twelve words and the second square code');
  if (release() !== first) throw new Error('the running release is not the one that was installed');

  await phone.goto(`${pages}/setup`);
  await phone.fill('#code', words);
  await phone.fill('#phrase', PHRASE);
  await phone.shot('setup-filled');
  await phone.tap('#go');
  await phone.waitFor("document.querySelector('#status').textContent.includes('approves for the box')", 'the setup answer');
  await phone.shot('setup-done');
  seen('the phone set the box up with its passkey on port 8443');

  const connecting = kbox('connect', '--box', `https://${domain}:9443`, '--label', LABEL);
  await phone.goto(`${pages}/`);
  await phone.tap('#open');
  await phone.waitFor("!document.querySelector('#tools').hidden", 'the tools');
  await phone.fill('#label', LABEL);
  await phone.tap('#window');
  await phone.waitFor("document.querySelector('#status').textContent.includes('may enrol')", 'the enrol window');
  await phone.shot('enrol-window');
  if ((await connecting.ended) !== 0) throw new Error('kbox connect failed');
  await kboxDone(0, 'status');
  seen('this machine has its control pass and reads the box');

  const installing = kbox('update', good ?? '', '--repo', '/repo', '--wait');
  await until('the update waits for approval', 15, () => (/Install key box version/.test(installing.text) ? true : undefined));
  await approve(phone, 'Install key box version', 'update');
  if ((await installing.ended) !== 0) throw new Error('the good update was not installed');
  const second = release();
  if (second === first) throw new Error('kbox says installed, but the release is the old one');
  seen(`a real update installed: ${first.slice(0, 12)} -> ${second.slice(0, 12)}`);

  const breaking = kbox('update', drill ?? '', '--repo', '/repo', '--wait');
  await until('the broken update waits for approval', 15, () => (/Install key box version/.test(breaking.text) ? true : undefined));
  await approve(phone, 'Install key box version', 'broken-update');
  if ((await breaking.ended) !== 1 || !/back/i.test(breaking.text)) throw new Error('the broken update did not end as rolled back');
  if (release() !== second) throw new Error('after the rollback the box is not on the earlier release');
  await kboxDone(0, 'status');
  seen('a broken update rolled back; the box answers on the earlier release');

  monitor('system_reset');
  await nap(20_000);
  await until('the box ready after a power cut', 20, isReady);
  await kboxDone(0, 'status');
  if (release() !== second) throw new Error('after the restart another release runs');
  await phone.goto(`${pages}/`);
  await phone.tap('#open');
  await phone.waitFor("document.querySelector('#phrase').textContent.includes('Your phrase')", 'the phrase after the restart');
  picture('screen-after-restart');
  seen('the box came back from a power cut with its phone, its pass and its release');
}

mkdirSync(out, { recursive: true });
mkdirSync(join(out, 'kbox'), { recursive: true, mode: 0o700 });
const browser = await launchChromium(domain, 8443);
const phone = await Phone.open(browser.cdp, out);
try {
  await walk(phone);
  console.log('ALL SEEN');
} catch (error) {
  await phone.shot('where-it-stopped').catch(() => console.log('no picture of where it stopped'));
  console.log(`STOPPED: ${error instanceof Error ? error.message : String(error)}`);
  console.log(`the phone's trouble: ${JSON.stringify(phone.trouble).slice(0, 1500)}`);
  process.exitCode = 1;
} finally {
  browser.cdp.close();
  await browser.stop();
}
