// What a `kbox` test runs against: the program as its own process, a TLS front on loopback that hands requests to a core's unix socket
// the way Caddy does (it alone sets `x-kb-client-ip`), a scripted box for the answers a real core cannot be made to give, and a pass
// file. Every run is checked for a pass in its arguments and output. Run directly, this file does nothing.
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { createServer } from 'node:https';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import { onTestEnd, tempDir } from '../kit/index.ts';
import type { NodeRun } from '../kit/index.ts';
import { makeCertificate } from '../kit/tls.ts';

const KBOX = new URL('../../scripts/kbox.ts', import.meta.url).pathname;
/** The shape of a machine pass anywhere in a text: none may ever show. */
export const PASS = /kbt_[A-Za-z0-9_-]{43}/;
/** A made-up pass of the right shape. */
export const MADE_UP_PASS = `kbt_${'A'.repeat(43)}`;

export interface Home {
  /** The folder `KBOX_HOME` names. */
  readonly dir: string;
  readonly file: string;
  /** The test certificate authority, for `NODE_EXTRA_CA_CERTS`. */
  readonly ca: string;
  readonly key: string;
  readonly cert: string;
  /** Writes a pass as `connect` would. */
  writePass(origin: string, token: string): void;
}

export async function kboxHome(t: TestContext): Promise<Home> {
  const root = await tempDir(t);
  const { key, cert } = makeCertificate(root, 'localhost');
  const dir = join(root, 'keybox');
  const file = join(dir, 'control');
  return {
    dir,
    file,
    ca: join(root, 'cert.pem'),
    key,
    cert,
    writePass: (origin, token) => {
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      writeFileSync(file, `${origin}\n${token}\n`, { mode: 0o600 });
    },
  };
}

export interface Running {
  readonly stdout: () => string;
  /** Resolves once `text` is on stdout; rejects when the process ended without it. */
  waitFor(text: string): Promise<void>;
  readonly done: Promise<NodeRun>;
  /** What Ctrl-C sends. */
  interrupt(): void;
}

/** Starts `kbox <args>`; it is killed when the test ends if it is still alive. */
export function startKbox(t: TestContext, home: Home, args: readonly string[], env: Readonly<Record<string, string>> = {}): Running {
  assert.doesNotMatch(args.join(' '), PASS, 'no pass in the arguments');
  const child = spawn(process.execPath, [KBOX, ...args], {
    env: { PATH: process.env['PATH'] ?? '', HOME: join(home.dir, '..'), KBOX_HOME: home.dir, NODE_EXTRA_CA_CERTS: home.ca, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  let err = '';
  let ended = false;
  child.stdout.on('data', (c: Buffer) => void (out += c.toString('utf8')));
  child.stderr.on('data', (c: Buffer) => void (err += c.toString('utf8')));
  const done = new Promise<NodeRun>((resolve, reject) => {
    child.on('error', reject);
    child.on('close', (status, signal) => {
      ended = true;
      assert.doesNotMatch(`${out}${err}`, PASS, 'no pass in the output');
      resolve({ status, signal, stdout: out, stderr: err });
    });
  });
  onTestEnd(t, 'process', async () => {
    child.kill('SIGKILL');
    await done;
  });
  return {
    stdout: () => out,
    done,
    interrupt: () => void child.kill('SIGINT'),
    // Woken by the output itself and by the end of the process.
    waitFor: (text) =>
      new Promise<void>((resolve, reject) => {
        const check = (): void => {
          if (!out.includes(text) && !ended) return;
          child.stdout.off('data', check);
          child.off('close', check);
          if (out.includes(text)) resolve();
          else reject(new Error(`"${text}" never printed: ${out}${err}`));
        };
        child.stdout.on('data', check);
        child.on('close', check);
        check();
      }),
  };
}

export const runKbox = (t: TestContext, home: Home, args: readonly string[], env?: Readonly<Record<string, string>>): Promise<NodeRun> => startKbox(t, home, args, env).done;

async function listen(t: TestContext, home: Home, handle: (req: IncomingMessage, res: ServerResponse) => void): Promise<string> {
  const server = createServer({ key: home.key, cert: home.cert }, handle);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  onTestEnd(t, 'process', () => {
    server.closeAllConnections();
    server.close();
  });
  return `https://localhost:${(server.address() as AddressInfo).port}`;
}

/** The box's 443 in front of a core that listens on `socketPath`. */
export const tlsFront = (t: TestContext, home: Home, socketPath: string): Promise<string> =>
  listen(t, home, (req, res) => {
    const onward = request({ socketPath, path: req.url ?? '/', method: req.method ?? 'GET', headers: { ...req.headers, 'x-kb-client-ip': '203.0.113.9' } }, (answer) => {
      res.writeHead(answer.statusCode ?? 502, answer.headers);
      answer.pipe(res);
    });
    onward.on('error', () => res.destroy());
    req.pipe(onward);
  });

export interface FakeRequest {
  readonly method: string;
  /** Path and query. */
  readonly target: string;
  readonly body: Buffer;
  readonly authorization: string | undefined;
}
/** `drop`: the request is read and the connection cut with no answer. `proxy`: an answer that is not the box's (Caddy while core is down). */
export type FakeAnswer = { readonly status: number; readonly json: unknown } | 'drop' | 'proxy';

export interface FakeBox {
  readonly origin: string;
  readonly requests: readonly FakeRequest[];
}

/** A box that answers as `answer` says, with the header every answer of the real one carries. */
export async function fakeBox(t: TestContext, home: Home, answer: (request: FakeRequest) => FakeAnswer): Promise<FakeBox> {
  const requests: FakeRequest[] = [];
  const origin = await listen(t, home, (req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => void chunks.push(c));
    req.on('end', () => {
      const seen = { method: req.method ?? '', target: req.url ?? '', body: Buffer.concat(chunks), authorization: req.headers.authorization };
      requests.push(seen);
      const reply = answer(seen);
      if (reply === 'drop') return void req.socket.destroy();
      if (reply === 'proxy') return void res.writeHead(502).end();
      res.writeHead(reply.status, { 'content-type': 'application/json', 'kb-api-version': '1' });
      res.end(JSON.stringify(reply.json));
    });
  });
  return { origin, requests };
}

/** An error answer in the box's one shape. */
export const refusal = (status: number, code: string, detail?: object): FakeAnswer => ({ status, json: { error: { code, message: 'fixed', ...(detail === undefined ? {} : { detail }) } } });

const IDENTITY = { GIT_AUTHOR_NAME: 'kbox test', GIT_AUTHOR_EMAIL: 'test@invalid', GIT_COMMITTER_NAME: 'kbox test', GIT_COMMITTER_EMAIL: 'test@invalid', GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_SYSTEM: '/dev/null' };
export const GIT_ENV: Readonly<Record<string, string>> = IDENTITY;

/** Runs git in `dir` and gives its stdout; a failure is thrown. */
export function git(dir: string, ...args: readonly string[]): string {
  const done = spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8', env: { ...process.env, ...IDENTITY } });
  if (done.status !== 0) throw new Error(`git ${args[0] ?? ''} failed: ${done.stderr}`);
  return done.stdout.trim();
}

/** A repository with one commit holding `files`; those named in `executable` carry the execute bit. */
export async function repoOf(t: TestContext, files: Readonly<Record<string, string>>, executable: readonly string[] = []): Promise<{ readonly dir: string; readonly commit: string }> {
  const dir = await tempDir(t);
  git(dir, 'init', '-q');
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(join(dir, path, '..'), { recursive: true });
    writeFileSync(join(dir, path), text, { mode: executable.includes(path) ? 0o755 : 0o644 });
  }
  git(dir, 'add', '-A');
  git(dir, 'commit', '-qm', 'a release');
  return { dir, commit: git(dir, 'rev-parse', 'HEAD') };
}
