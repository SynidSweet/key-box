// KBOX-6 (binary downloads, the pure half): which pinned binaries an update must download, where each sits in its official
// archive, how a redirect is followed, and the streaming tar scanner that finds the one member and yields its bytes and
// nothing else. The shell half (the egress gate, the file, the hash) is tested in binary-download.test.ts.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { memberScanner, nextHop } from '../src/pure/binary-download.ts';
import type { ScanLimits, ScanStep } from '../src/pure/binary-download.ts';
import { archiveMember, newPins } from '../src/pure/runtime-lock.ts';
import type { PinnedBinary } from '../src/pure/runtime-lock.ts';
import { checkProperty, seedFor } from './kit/index.ts';
import { caddyTar, gnuLongName, nodeTar, paxFor, patchHeader } from './support/binary-archives.ts';
import { tarOf } from './support/tar.ts';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);
const pin = (name: 'node' | 'caddy', sha256: string, version = '24.11.1', arch = 'arm64'): PinnedBinary => ({
  name,
  version,
  arch,
  sha256,
  url: name === 'node' ? `https://nodejs.org/dist/v${version}/node-v${version}-linux-${arch}.tar.gz` : `https://github.com/caddyserver/caddy/releases/download/v${version}/caddy_${version}_linux_${arch}.tar.gz`,
});

// --- which binaries, and where in the archive ---------------------------------------------------------------------------

test('KBOX-6 an update downloads only the pins whose sha256 differs from the running lock; with no running lock it downloads every pin', () => {
  const running = [pin('node', A), pin('caddy', A)];
  assert.deepEqual(newPins([pin('node', B), pin('caddy', A)], running), [pin('node', B)]);
  assert.deepEqual(newPins([pin('node', A), pin('caddy', A)], running), []);
  assert.deepEqual(newPins([pin('node', A), pin('caddy', B)], undefined), [pin('node', A), pin('caddy', B)]);
});

test('KBOX-6 the member taken from an archive is the one the bootstrap extracts: node-v<version>-linux-<arch>/bin/node, and caddy at the top', () => {
  assert.equal(archiveMember(pin('node', A)), 'node-v24.11.1-linux-arm64/bin/node');
  assert.equal(archiveMember(pin('node', A, '25.0.2', 'x64')), 'node-v25.0.2-linux-x64/bin/node');
  assert.equal(archiveMember(pin('caddy', A)), 'caddy');
});

// --- redirects ----------------------------------------------------------------------------------------------------------

const from = new URL('https://github.com/caddyserver/caddy/releases/download/v2.10.2/caddy.tar.gz');

test('KBOX-6 a 200 is the body; each redirect status with a Location is followed, a relative one resolved against the URL it came from', () => {
  assert.deepEqual(nextHop(from, 200, undefined, 0, 3), { kind: 'body' });
  for (const status of [301, 302, 303, 307, 308]) {
    const hop = nextHop(from, status, 'https://release-assets.githubusercontent.com/a?sig=1', 0, 3);
    assert.equal(hop.kind === 'follow' ? hop.url.href : hop.kind, 'https://release-assets.githubusercontent.com/a?sig=1', String(status));
  }
  const relative = nextHop(from, 302, '/elsewhere/x', 1, 3);
  assert.equal(relative.kind === 'follow' ? relative.url.href : relative.kind, 'https://github.com/elsewhere/x');
});

test('KBOX-6 a redirect past the hop limit is refused redirects (a loop ends there); the limit-th hop is still followed', () => {
  assert.equal(nextHop(from, 302, from.href, 2, 3).kind, 'follow');
  assert.deepEqual(nextHop(from, 302, from.href, 3, 3), { kind: 'refused', code: 'redirects' });
});

test('KBOX-6 a redirect to plain http is refused host; a redirect with no Location, a Location that is no URL and any other status are refused status', () => {
  assert.deepEqual(nextHop(from, 302, 'http://release-assets.githubusercontent.com/a', 0, 3), { kind: 'refused', code: 'host' });
  assert.deepEqual(nextHop(from, 302, undefined, 0, 3), { kind: 'refused', code: 'status' });
  assert.deepEqual(nextHop(from, 302, 'https://[bad', 0, 3), { kind: 'refused', code: 'status' });
  for (const status of [0, 204, 206, 304, 403, 404, 500]) assert.deepEqual(nextHop(from, status, 'https://github.com/x', 0, 3), { kind: 'refused', code: 'status' }, String(status));
});

// --- the member scanner --------------------------------------------------------------------------------------------------

const LIMITS: ScanLimits = { memberBytes: 1024 * 1024, unpackedBytes: 16 * 1024 * 1024, headerBytes: 4096 };
const NODE = Buffer.from('#!/bin/sh\necho stand-in node\n'.repeat(40));
const CADDY = Buffer.from('caddy stand-in bytes\n'.repeat(70));

/** Feeds `bytes` to a scanner in pieces of the given sizes (the rest in one piece) and returns what it yielded and how it ended. */
function scan(member: string, bytes: Uint8Array, sizes: readonly number[] = [], limits: ScanLimits = LIMITS): { readonly data: Buffer; readonly end: ScanStep['kind'] | `refused:${string}` } {
  const scanner = memberScanner(member, limits);
  const out: Uint8Array[] = [];
  let at = 0;
  const pieces = [...sizes, bytes.length];
  for (const size of pieces) {
    if (at >= bytes.length) break;
    const step = scanner.push(bytes.subarray(at, Math.min(bytes.length, at + size)));
    at += size;
    if (step.kind === 'refused') return { data: Buffer.concat(out), end: `refused:${step.code}` };
    out.push(...step.data);
    if (step.kind === 'done') return { data: Buffer.concat(out), end: 'done' };
  }
  const last = scanner.end();
  return { data: Buffer.concat(out), end: last.kind === 'refused' ? `refused:${last.code}` : last.kind };
}

test('KBOX-6 the scanner yields exactly the member bytes of a Node-shaped archive (directories, a GNU long name, a symlink around it) and stops at its end', () => {
  assert.deepEqual(scan('node-v24.11.1-linux-arm64/bin/node', nodeTar(NODE)), { data: NODE, end: 'done' });
  assert.deepEqual(scan('caddy', caddyTar(CADDY)), { data: CADDY, end: 'done' });
});

test('KBOX-6 the scanner yields the same bytes however the stream is cut into chunks (property)', () => {
  const archive = nodeTar(NODE);
  checkProperty(seedFor(process.env), 200, (rng) => {
    const sizes = Array.from({ length: 40 }, () => 1 + rng.int(700));
    assert.deepEqual(scan('node-v24.11.1-linux-arm64/bin/node', archive, sizes), { data: NODE, end: 'done' });
  });
});

test('KBOX-6 an archive without the member is refused missing, whether it ends with its end blocks or just stops between entries', () => {
  assert.deepEqual(scan('caddy', tarOf([{ name: 'LICENSE', body: 'x' }])), { data: Buffer.alloc(0), end: 'refused:missing' });
  assert.deepEqual(scan('caddy', tarOf([{ name: 'LICENSE', body: 'x' }], { end: false })), { data: Buffer.alloc(0), end: 'refused:missing' });
});

test('KBOX-6 an archive that stops inside the member, inside another entry or inside a header is refused archive', () => {
  const archive = caddyTar(CADDY);
  const memberData = 5 * 512; // LICENSE (header + 1 block), README.md (header + 1 block), caddy's header, then its bytes
  assert.equal(scan('caddy', archive.subarray(0, memberData + 100)).end, 'refused:archive', 'inside the member');
  assert.equal(scan('caddy', archive.subarray(0, 700)).end, 'refused:archive', 'inside LICENSE');
  assert.equal(scan('caddy', archive.subarray(0, 1024 + 100)).end, 'refused:archive', 'inside README.md\'s header');
});

test('KBOX-6 a header with a wrong checksum or without the ustar magic is refused archive', () => {
  const archive = caddyTar(CADDY);
  const badSum = Uint8Array.from(archive);
  badSum[0] = 0x4d; // the first header's name, its checksum left as it was
  assert.equal(scan('caddy', badSum).end, 'refused:archive');
  assert.equal(scan('caddy', patchHeader(archive, 0, (h) => h.set(new TextEncoder().encode('xxxxx'), 257))).end, 'refused:archive');
});

test('KBOX-6 a member larger than the binary limit is refused too_large before any of its bytes is yielded; one at the limit is taken', () => {
  const body = Buffer.alloc(2048, 0x41);
  const archive = tarOf([{ name: 'caddy', body }]);
  assert.deepEqual(scan('caddy', archive, [], { ...LIMITS, memberBytes: 2047 }), { data: Buffer.alloc(0), end: 'refused:too_large' });
  assert.deepEqual(scan('caddy', archive, [], { ...LIMITS, memberBytes: 2048 }), { data: body, end: 'done' });
});

test('KBOX-6 an archive that unpacks past the unpacked limit before the member ends is refused too_large', () => {
  const archive = tarOf([{ name: 'pad', body: Buffer.alloc(8192) }, { name: 'caddy', body: CADDY }]);
  assert.equal(scan('caddy', archive, [], { ...LIMITS, unpackedBytes: 8192 }).end, 'refused:too_large');
  assert.equal(scan('caddy', archive, [], { ...LIMITS, unpackedBytes: archive.length }).end, 'done');
});

test('KBOX-6 the unpacked limit stops a padding-only archive before its end blocks (too_large, not missing) and is counted inside the member too', () => {
  const bomb = tarOf([{ name: 'pad', body: Buffer.alloc(8192) }]);
  assert.equal(scan('caddy', bomb, [], { ...LIMITS, unpackedBytes: 8192 }).end, 'refused:too_large');
  const member = tarOf([{ name: 'caddy', body: Buffer.alloc(2048, 0x43) }]);
  assert.equal(scan('caddy', member, [], { ...LIMITS, unpackedBytes: 512 + 1000 }).end, 'refused:too_large');
  assert.equal(scan('caddy', member, [], { ...LIMITS, unpackedBytes: 512 + 2048 }).end, 'done');
});

test('KBOX-6 a pax path or GNU long name names the next entry: that entry is the member, and an entry whose own field says the member but is renamed is not', () => {
  const viaPax = tarOf([paxFor('caddy'), { name: 'not-it', body: CADDY }]);
  assert.deepEqual(scan('caddy', viaPax), { data: CADDY, end: 'done' });
  const viaGnu = tarOf([gnuLongName('caddy'), { name: 'not-it', body: CADDY }]);
  assert.deepEqual(scan('caddy', viaGnu), { data: CADDY, end: 'done' });
  const renamed = tarOf([paxFor('docs/caddy'), { name: 'caddy', body: 'decoy' }, { name: 'caddy', body: CADDY }]);
  assert.deepEqual(scan('caddy', renamed), { data: CADDY, end: 'done' });
});

test('KBOX-6 a pax size names the next entry\'s size in place of its header field', () => {
  const archive = tarOf([paxFor('caddy', CADDY.length), { name: 'caddy', body: CADDY, declaredSize: 0 }]);
  assert.deepEqual(scan('caddy', archive), { data: CADDY, end: 'done' });
});

test('KBOX-6 a malformed pax record and an extended header over the header limit are refused archive', () => {
  assert.equal(scan('caddy', tarOf([{ name: 'PaxHeaders/x', type: 'x', body: '99 path=caddy\n' }, { name: 'caddy', body: CADDY }])).end, 'refused:archive');
  assert.equal(scan('caddy', tarOf([{ name: 'PaxHeaders/x', type: 'x', body: 'path=caddy\n' }, { name: 'caddy', body: CADDY }])).end, 'refused:archive');
  assert.equal(scan('caddy', tarOf([gnuLongName('x'.repeat(5000)), { name: 'caddy', body: CADDY }])).end, 'refused:archive');
});

test('KBOX-6 the member as a symlink, hard link or directory is refused archive, never followed or skipped past', () => {
  for (const [type, linkname] of [['2', '/etc/shadow'], ['1', 'LICENSE'], ['5', '']] as const) {
    assert.equal(scan('caddy', tarOf([{ name: type === '5' ? 'caddy/' : 'caddy', type, linkname }, { name: 'caddy', body: CADDY }])).end, 'refused:archive', type);
  }
});

test('KBOX-6 a leading ./ on an entry name matches the member', () => {
  assert.deepEqual(scan('caddy', tarOf([{ name: './caddy', body: CADDY }])), { data: CADDY, end: 'done' });
});

test('KBOX-6 the POSIX prefix field is joined to the name; under the GNU magic the same bytes are not a prefix', () => {
  const posix = tarOf([{ name: 'node', prefix: 'node-v24.11.1-linux-arm64/bin', body: NODE }]);
  assert.deepEqual(scan('node-v24.11.1-linux-arm64/bin/node', posix), { data: NODE, end: 'done' });
  const gnu = patchHeader(posix, 0, (h) => h.set(new TextEncoder().encode('ustar  \u0000'), 257));
  assert.deepEqual(scan('node', gnu), { data: NODE, end: 'done' });
});
