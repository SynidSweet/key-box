// `kbox connect`: the pass is made on this machine, the box takes it only inside the window the owner opens on the phone, and the pass
// never shows in arguments or output. Against the real approval core behind a TLS front; the waits that take minutes run `main` in
// process with a clock and a transport of the test's own.
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { main } from '../scripts/kbox/cli.ts';
import { defaultLabel } from '../scripts/kbox/words.ts';
import type { Exchange, Transport } from '../scripts/kbox/transport.ts';
import { systemDeps } from '../scripts/kbox.ts';
import { RP, approveWorld, challenges, wire } from './support/approve-world.ts';
import type { World } from './support/approve-world.ts';
import { PASS, kboxHome, runKbox, startKbox, tlsFront } from './support/kbox-box.ts';
import type { Home } from './support/kbox-box.ts';

async function openWindow(w: World, label: string): Promise<void> {
  const nonce = await w.nonce('op');
  const op = { kind: 'enrol_window_open', label };
  const reply = await w.call('/app/op', { json: { op, proof: wire(nonce, w.owner.prove(challenges.op(op, nonce), RP)) } });
  assert.equal(reply.status, 200, reply.body);
}

const mode = (path: string): number => statSync(path).mode & 0o777;

test('connect asks until the owner opens the window for its label, then the pass works and stays private', async (t) => {
  const w = await approveWorld(t);
  const home = await kboxHome(t);
  const origin = await tlsFront(t, home, join(w.stateDir, '..', 'http.sock'));
  const running = startKbox(t, home, ['connect', '--box', origin, '--label', 'desk-control']);
  await running.waitFor('Let this machine enrol for ten minutes');
  assert.match(running.stdout(), /desk-control/);
  await openWindow(w, 'desk-control');
  const done = await running.done;
  assert.equal(done.status, 0, done.stderr);
  assert.deepEqual([mode(home.dir), mode(home.file)], [0o700, 0o600]);
  const [first, second, ...rest] = readFileSync(home.file, 'utf8').split('\n');
  assert.equal(first, origin);
  assert.match(second ?? '', PASS);
  assert.deepEqual(rest, ['']);
  assert.deepEqual(w.parts.meta.snapshot().machines.map((m) => [m.label, m.scope]), [['desk-control', 'control']]);
  const status = await runKbox(t, home, ['status']);
  assert.equal(status.status, 0, status.stderr);
});

test('Ctrl-C while connect waits for the window removes the pass', async (t) => {
  const w = await approveWorld(t);
  const home = await kboxHome(t);
  const origin = await tlsFront(t, home, join(w.stateDir, '..', 'http.sock'));
  const running = startKbox(t, home, ['connect', '--box', origin, '--label', 'desk-control']);
  await running.waitFor('Waiting...');
  running.interrupt();
  const done = await running.done;
  assert.equal(done.status, 1, done.stderr);
  assert.equal(existsSync(home.file), false);
});

test('connect with the window already open is accepted at once', async (t) => {
  const w = await approveWorld(t);
  const home = await kboxHome(t);
  const origin = await tlsFront(t, home, join(w.stateDir, '..', 'http.sock'));
  await openWindow(w, 'desk-control');
  const done = await runKbox(t, home, ['connect', '--box', origin, '--label', 'desk-control']);
  assert.equal(done.status, 0, done.stderr);
  assert.equal(existsSync(home.file), true);
});

test('connecting to a new box sets the key list of the box before aside: a stolen box still has its list after the next status', async (t) => {
  const w = await approveWorld(t);
  const home = await kboxHome(t);
  const origin = await tlsFront(t, home, join(w.stateDir, '..', 'http.sock'));
  const before = '{"taken_at":1,"keys":[{"keyref":"openai/p/STOLEN","platform":"openai","projects":["p"],"class":"master","platform_key_ids":[]}]}\n';
  mkdirSync(home.dir, { recursive: true, mode: 0o700 });
  writeFileSync(join(home.dir, 'keys.json'), before, { mode: 0o600 });
  await openWindow(w, 'desk-control');
  const connected = await runKbox(t, home, ['connect', '--box', origin, '--label', 'desk-control']);
  assert.equal(connected.status, 0, connected.stderr);
  const aside = readdirSync(home.dir).filter((name) => /^keys-before-.*\.json$/.test(name));
  assert.equal(aside.length, 1, connected.stdout);
  const kept = join(home.dir, aside[0] ?? '');
  assert.ok(connected.stdout.includes(kept), 'connect says where the earlier list is');
  const status = await runKbox(t, home, ['status']);
  assert.equal(status.status, 0, status.stderr);
  assert.deepEqual([readFileSync(kept, 'utf8'), mode(kept)], [before, 0o600]);
});

test('connect never overwrites a pass: it says so and the file is untouched', async (t) => {
  const home = await kboxHome(t);
  home.writePass('https://localhost:1', `kbt_${'B'.repeat(43)}`);
  const before = readFileSync(home.file, 'utf8');
  const done = await runKbox(t, home, ['connect', '--box', 'https://localhost:1']);
  assert.equal(done.status, 1);
  assert.match(done.stderr, /already/);
  assert.equal(readFileSync(home.file, 'utf8'), before);
});

test('connect to a box that cannot be reached leaves no pass and says nothing was sent', async (t) => {
  const home = await kboxHome(t);
  const done = await runKbox(t, home, ['connect', '--box', 'https://localhost:1']);
  assert.equal(done.status, 1);
  assert.match(done.stderr, /nothing was sent/i);
  assert.equal(existsSync(home.file), false);
});

test('a label the box already knows ends connect and removes the new pass', async (t) => {
  const w = await approveWorld(t);
  w.token('desk-control', 'control');
  const home = await kboxHome(t);
  const origin = await tlsFront(t, home, join(w.stateDir, '..', 'http.sock'));
  const done = await runKbox(t, home, ['connect', '--box', origin, '--label', 'desk-control']);
  assert.equal(done.status, 1);
  assert.match(done.stderr, /label_taken/);
  assert.equal(existsSync(home.file), false);
});

const NO_WINDOW: Exchange = { kind: 'answer', status: 403, version: '1', body: Buffer.from('{"error":{"code":"forbidden","message":"m","detail":{"code":"no_window"}}}') };

interface InProcess {
  readonly home: Home;
  readonly lines: string[];
  readonly sent: () => number;
  run(args: readonly string[]): Promise<number>;
  interrupt(): void;
  readonly slept: () => number;
}

async function inProcess(t: TestContext, answer: (call: number) => Exchange, onSleep: (interrupt: () => void) => void = () => undefined): Promise<InProcess> {
  const home = await kboxHome(t);
  const lines: string[] = [];
  let sent = 0;
  let now = 0;
  let stop: () => void = () => undefined;
  const send: Transport = () => {
    sent += 1;
    return Promise.resolve(answer(sent));
  };
  const deps = {
    ...systemDeps(),
    env: { KBOX_HOME: home.dir },
    out: (line: string) => void lines.push(line),
    err: (line: string) => void lines.push(line),
    now: () => now,
    sleep: (ms: number) => {
      now += ms;
      onSleep(() => stop());
      return Promise.resolve();
    },
    onInterrupt: (handler: () => void) => {
      stop = handler;
      return () => undefined;
    },
    send,
  };
  return { home, lines, sent: () => sent, slept: () => now, run: (args) => main(args, deps), interrupt: () => stop() };
}

const CONNECT = ['connect', '--box', 'https://box.example', '--label', 'desk-control'];

test('connect asks every 5 seconds for 15 minutes, then gives up and removes the pass', async (t) => {
  const p = await inProcess(t, () => NO_WINDOW);
  assert.equal(await p.run(CONNECT), 1);
  assert.equal(p.slept(), 15 * 60_000);
  assert.equal(p.sent(), 181);
  assert.equal(existsSync(p.home.file), false);
});

test('connect whose answer is lost keeps the pass, because the box may have taken it, and says to run status', async (t) => {
  const p = await inProcess(t, (call) => (call === 1 ? NO_WINDOW : { kind: 'lost', why: 'ECONNRESET' }));
  assert.equal(await p.run(CONNECT), 3);
  assert.equal(existsSync(p.home.file), true);
  assert.match(p.lines.join('\n'), /kbox status/);
});

test('connect whose answer is lost also sets the key list of the box before aside: the status it advises would write over it', async (t) => {
  const before = '{"taken_at":1,"keys":[]}\n';
  const p = await inProcess(t, () => ({ kind: 'lost', why: 'ECONNRESET' }));
  mkdirSync(p.home.dir, { recursive: true, mode: 0o700 });
  writeFileSync(join(p.home.dir, 'keys.json'), before, { mode: 0o600 });
  assert.equal(await p.run(CONNECT), 3);
  const aside = readdirSync(p.home.dir).filter((name) => /^keys-before-.*\.json$/.test(name));
  assert.equal(aside.length, 1);
  const kept = join(p.home.dir, aside[0] ?? '');
  assert.equal(readFileSync(kept, 'utf8'), before);
  assert.ok(p.lines.join('\n').includes(kept), 'connect says where the earlier list is');
  assert.equal(existsSync(join(p.home.dir, 'keys.json')), false);
});

test('connect keeps the pass when the box failed inside, because it may have taken it before failing', async (t) => {
  const p = await inProcess(t, () => ({ kind: 'answer', status: 500, version: '1', body: Buffer.from('{"error":{"code":"internal","message":"m"}}') }));
  assert.equal(await p.run(CONNECT), 3);
  assert.equal(existsSync(p.home.file), true);
});

test('connect stopped by the user between two asks removes the pass', async (t) => {
  let stopped = false;
  const p = await inProcess(t, () => NO_WINDOW, (interrupt) => {
    stopped = true;
    interrupt();
  });
  await p.run(CONNECT);
  assert.equal(stopped, true);
  assert.equal(existsSync(p.home.file), false);
});

test('an unsafe pass file or folder is refused before anything is sent', async (t) => {
  const p = await inProcess(t, () => NO_WINDOW);
  p.home.writePass('https://box.example', `kbt_${'C'.repeat(43)}`);
  chmodSync(p.home.file, 0o644);
  assert.equal(await p.run(['status']), 1);
  chmodSync(p.home.file, 0o600);
  renameSync(p.home.file, `${p.home.file}.real`);
  symlinkSync(`${p.home.file}.real`, p.home.file);
  assert.equal(await p.run(['status']), 1);
  assert.equal(p.sent(), 0);
  assert.doesNotMatch(p.lines.join('\n'), PASS);
});

test('the default label is the host name made to fit the box rule, ending in -control', () => {
  assert.equal(defaultLabel('Desk.Local'), 'desk-local-control');
  assert.equal(defaultLabel('a'.repeat(40)), `${'a'.repeat(24)}-control`);
  assert.equal(defaultLabel('b_1'), 'b-1-control');
});
