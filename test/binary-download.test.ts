// KBOX-6 (binary downloads, the shell half): core fetches a new pinned binary's official archive through the egress gate as
// caller `update`, follows only redirects to hosts the real deploy/egress-hosts.json lists for `update`, unpacks the one
// member, and puts it under `<H>.bin/<name>` only once its sha256 is the pin's. Every failure leaves nothing in `<H>.bin`
// (no part file, no final file), writes one `update.download` audit row and rejects with a fixed code. A loopback stand-in
// plays the download hosts; nothing leaves the machine.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { DOWNLOAD_LIMITS } from '../src/pure/binary-download.ts';
import type { DownloadCode, DownloadLimits } from '../src/pure/binary-download.ts';
import type { PinnedBinary } from '../src/pure/runtime-lock.ts';
import { DownloadRefused, createBinaryFetcher, systemDownloadFiles } from '../src/shell/binary-fetcher.ts';
import type { DownloadFiles } from '../src/shell/binary-fetcher.ts';
import { FakeAudit } from './fakes/audit.ts';
import { TimedClock, seededRandom, tempDir, waitUntil } from './kit/index.ts';
import { caddyTar, gz, nodeTar } from './support/binary-archives.ts';
import { body, cutAfter, redirect, stallAfter, standIn } from './support/download-world.ts';

const H = 'e'.repeat(64);
/** Incompressible, so half the gzipped archive carries part of the member. */
const NODE = Buffer.from(seededRandom(6).bytes(64 * 1024));
const CADDY = Buffer.from('#!/bin/sh\necho stand-in caddy 2.11\n'.repeat(300));
const sha = (b: Uint8Array): string => createHash('sha256').update(b).digest('hex');

const NODE_URL = 'https://nodejs.org/dist/v25.0.2/node-v25.0.2-linux-arm64.tar.gz';
const CADDY_URL = 'https://github.com/caddyserver/caddy/releases/download/v2.11.0/caddy_2.11.0_linux_arm64.tar.gz';
const NODE_PATH = 'nodejs.org/dist/v25.0.2/node-v25.0.2-linux-arm64.tar.gz';
const CADDY_PATH = 'github.com/caddyserver/caddy/releases/download/v2.11.0/caddy_2.11.0_linux_arm64.tar.gz';
/** The asset host github.com's release download redirected to (HEAD request, 2026-12-19). */
const ASSET = 'release-assets.githubusercontent.com/github-production-release-asset/29207621/018e635e';

const nodePin = (binary: Uint8Array = NODE): PinnedBinary => ({ name: 'node', version: '25.0.2', arch: 'arm64', sha256: sha(binary), url: NODE_URL });
const caddyPin: PinnedBinary = { name: 'caddy', version: '2.11.0', arch: 'arm64', sha256: sha(CADDY), url: CADDY_URL };
const NODE_ARCHIVE = gz(nodeTar(NODE, '25.0.2'));

async function world(t: TestContext, options: { readonly files?: DownloadFiles; readonly limits?: DownloadLimits } = {}) {
  const clock = new TimedClock(1_000);
  const server = await standIn(t, clock);
  const dir = join(await tempDir(t), `${H}.bin`);
  mkdirSync(dir);
  const audit = new FakeAudit();
  const fetcher = createBinaryFetcher({ egress: server.egress, scheduler: clock, clock, audit, ...options });
  const rows = () => audit.entries().map((e) => [e.action, e.subject, e.detail]);
  return { clock, server, dir, fetcher, rows };
}

async function refusedWith(work: Promise<void>, code: DownloadCode): Promise<void> {
  await assert.rejects(work, (e: unknown) => {
    assert.ok(e instanceof DownloadRefused, String(e));
    assert.equal(e.code, code);
    return true;
  });
}

test('KBOX-6 a new Node pin is downloaded from nodejs.org through the gate, unpacked, verified and placed at <H>.bin/node, with one audit row', async (t) => {
  const w = await world(t);
  w.server.serve(NODE_PATH, body(NODE_ARCHIVE));
  await w.fetcher.fetch({ release: H, pin: nodePin(), dir: w.dir });
  assert.deepEqual(readdirSync(w.dir), ['node'], 'only the final name, no part file');
  assert.deepEqual(readFileSync(join(w.dir, 'node')), NODE);
  assert.deepEqual(w.server.connects, ['nodejs.org']);
  assert.deepEqual(w.rows(), [['update.download', H, { binary: 'node', result: 'verified' }]]);
  assert.equal(w.clock.pendingTimers, 0, 'the deadline is cancelled');
});

test('KBOX-6 a new Caddy pin follows github.com\'s redirect to release-assets.githubusercontent.com, which the real host list gives to update', async (t) => {
  const w = await world(t);
  w.server.serve(CADDY_PATH, redirect(`https://${ASSET}?sig=abc&exp=1`));
  w.server.serve(ASSET, body(gz(caddyTar(CADDY))));
  await w.fetcher.fetch({ release: H, pin: caddyPin, dir: w.dir });
  assert.deepEqual(readFileSync(join(w.dir, 'caddy')), CADDY);
  assert.deepEqual(w.server.connects, ['github.com', 'release-assets.githubusercontent.com']);
});

test('KBOX-6 a member whose sha256 is not the pin is refused hash and leaves nothing in <H>.bin', async (t) => {
  const w = await world(t);
  w.server.serve(NODE_PATH, body(gz(nodeTar(Buffer.from('another binary\n'), '25.0.2'))));
  await refusedWith(w.fetcher.fetch({ release: H, pin: nodePin(), dir: w.dir }), 'hash');
  assert.deepEqual(readdirSync(w.dir), []);
  assert.deepEqual(w.rows(), [['update.download', H, { binary: 'node', result: 'refused', code: 'hash' }]]);
});

test('KBOX-6 a redirect to a host not listed for update is refused host and never connected to', async (t) => {
  const w = await world(t);
  w.server.serve(CADDY_PATH, redirect('https://objects.evil.example/caddy.tar.gz'));
  w.server.serve('objects.evil.example/caddy.tar.gz', body(gz(caddyTar(CADDY))));
  await refusedWith(w.fetcher.fetch({ release: H, pin: caddyPin, dir: w.dir }), 'host');
  assert.deepEqual(w.server.connects, ['github.com']);
  assert.deepEqual(readdirSync(w.dir), []);
});

test('KBOX-6 a redirect to a push host (listed, but for caller push) is refused host', async (t) => {
  const w = await world(t);
  w.server.serve(CADDY_PATH, redirect('https://fcm.googleapis.com/caddy.tar.gz'));
  await refusedWith(w.fetcher.fetch({ release: H, pin: caddyPin, dir: w.dir }), 'host');
  assert.deepEqual(w.server.connects, ['github.com']);
});

test('KBOX-6 a redirect loop is refused redirects after the hop limit', async (t) => {
  const w = await world(t);
  w.server.serve(CADDY_PATH, redirect(CADDY_URL, 307));
  await refusedWith(w.fetcher.fetch({ release: H, pin: caddyPin, dir: w.dir }), 'redirects');
  assert.equal(w.server.connects.length, DOWNLOAD_LIMITS.redirects + 1);
  assert.deepEqual(readdirSync(w.dir), []);
});

test('KBOX-6 an answer that is not 200 or a redirect is refused status', async (t) => {
  const w = await world(t);
  await refusedWith(w.fetcher.fetch({ release: H, pin: nodePin(), dir: w.dir }), 'status');
  assert.deepEqual(w.server.asked, [NODE_PATH]);
});

test('KBOX-6 an archive over the archive bound is refused too_large, whether its length is declared or only streamed', async (t) => {
  const limits = { ...DOWNLOAD_LIMITS, archiveBytes: NODE_ARCHIVE.length - 1 };
  const declared = await world(t, { limits });
  declared.server.serve(NODE_PATH, body(NODE_ARCHIVE));
  await refusedWith(declared.fetcher.fetch({ release: H, pin: nodePin(), dir: declared.dir }), 'too_large');
  assert.deepEqual(readdirSync(declared.dir), []);

  const streamed = await world(t, { limits });
  streamed.server.serve(NODE_PATH, (_req, res) => {
    res.writeHead(200);
    res.end(NODE_ARCHIVE);
  });
  await refusedWith(streamed.fetcher.fetch({ release: H, pin: nodePin(), dir: streamed.dir }), 'too_large');
  assert.deepEqual(readdirSync(streamed.dir), []);
});

test('KBOX-6 a connection cut inside the archive is refused truncated and the part file is removed', async (t) => {
  const w = await world(t);
  w.server.serve(NODE_PATH, cutAfter(NODE_ARCHIVE, Math.floor(NODE_ARCHIVE.length / 2)));
  await refusedWith(w.fetcher.fetch({ release: H, pin: nodePin(), dir: w.dir }), 'truncated');
  assert.deepEqual(readdirSync(w.dir), []);
});

test('KBOX-6 a download that stalls is refused timeout at the deadline and the part file is removed', async (t) => {
  const w = await world(t);
  w.server.serve(NODE_PATH, stallAfter(NODE_ARCHIVE, Math.floor(NODE_ARCHIVE.length / 2)));
  const run = w.fetcher.fetch({ release: H, pin: nodePin(), dir: w.dir });
  const part = join(w.dir, '.node.part');
  await waitUntil(() => existsSync(part) && statSync(part).size > 0, 'member bytes to be written to the part file');
  assert.deepEqual(readdirSync(w.dir), ['.node.part'], 'the bytes go to a part name, never the final one');
  w.clock.advance(DOWNLOAD_LIMITS.deadlineMs);
  await refusedWith(run, 'timeout');
  assert.deepEqual(readdirSync(w.dir), []);
  assert.equal(w.clock.pendingTimers, 0);
});

test('KBOX-6 a disk error while writing is refused disk and the part file is removed', async (t) => {
  let writes = 0;
  const failing: DownloadFiles = {
    ...systemDownloadFiles,
    create: async (path) => {
      const real = await systemDownloadFiles.create(path);
      return {
        ...real,
        write: (bytes) => {
          writes += 1;
          return writes === 1 ? real.write(bytes) : Promise.reject(Object.assign(new Error('no space left on device'), { code: 'ENOSPC' }));
        },
      };
    },
  };
  const w = await world(t, { files: failing });
  w.server.serve(NODE_PATH, body(NODE_ARCHIVE));
  await refusedWith(w.fetcher.fetch({ release: H, pin: nodePin(), dir: w.dir }), 'disk');
  assert.ok(writes >= 2, 'the failure came from a write after the first');
  assert.deepEqual(readdirSync(w.dir), []);
});

test('KBOX-6 an answer that is not gzip is refused archive; an archive without the member is refused missing', async (t) => {
  const notGzip = await world(t);
  notGzip.server.serve(NODE_PATH, body(Buffer.from('<html>not an archive</html>')));
  await refusedWith(notGzip.fetcher.fetch({ release: H, pin: nodePin(), dir: notGzip.dir }), 'archive');
  assert.deepEqual(readdirSync(notGzip.dir), []);

  const missing = await world(t);
  missing.server.serve(NODE_PATH, body(gz(nodeTar(NODE, '24.11.1'))));
  await refusedWith(missing.fetcher.fetch({ release: H, pin: nodePin(), dir: missing.dir }), 'missing');
  assert.deepEqual(readdirSync(missing.dir), []);
});

test('KBOX-6 a connection that breaks before any answer is refused unreachable', async (t) => {
  const w = await world(t);
  w.server.serve(NODE_PATH, (req) => req.socket.destroy());
  await refusedWith(w.fetcher.fetch({ release: H, pin: nodePin(), dir: w.dir }), 'unreachable');
  assert.deepEqual(readdirSync(w.dir), []);
});
