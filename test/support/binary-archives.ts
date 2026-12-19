// Stand-in release archives for the binary download tests (KBOX-6): gzipped tars laid out as the official Node and Caddy
// archives are (the member paths the bootstrap extracts), written with the independent ustar writer of tar.ts here, plus
// the pax and GNU long-name entries real archives carry. Run directly, this file does nothing.
import { gzipSync } from 'node:zlib';
import { tarOf } from './tar.ts';
import type { TarEntrySpec } from './tar.ts';

const BLOCK = 512;

/** One pax record `<len> <key>=<value>\n`, whose length counts its own digits. */
export function paxRecord(key: string, value: string): string {
  const rest = ` ${key}=${value}\n`;
  let len = Buffer.byteLength(rest) + 1;
  while (String(len).length + Buffer.byteLength(rest) !== len) len += 1;
  return `${len}${rest}`;
}

/** A pax `x` entry that sets the next entry's path (and size, when given). */
export const paxFor = (path: string, size?: number): TarEntrySpec => ({ name: 'PaxHeaders/x', type: 'x', body: paxRecord('path', path) + (size === undefined ? '' : paxRecord('size', String(size))) });

/** A GNU `L` entry: the next entry's name, NUL-terminated. */
export const gnuLongName = (path: string): TarEntrySpec => ({ name: '././@LongLink', type: 'L', body: `${path}\u0000` });

/** The Node archive's layout: `node-v<version>-linux-<arch>/` with `bin/node` among other files. */
export function nodeTar(binary: Uint8Array, version = '24.11.1', arch = 'arm64'): Uint8Array {
  const top = `node-v${version}-linux-${arch}`;
  return tarOf([
    { name: `${top}/`, type: '5' },
    { name: `${top}/CHANGELOG.md`, body: 'changes\n' },
    gnuLongName(`${top}/include/node/${'deep/'.repeat(30)}header.h`),
    { name: `${top}/include/node/deep/deep/header.h`, body: '#define X 1\n' },
    { name: `${top}/bin/`, type: '5' },
    { name: `${top}/bin/node`, body: binary, mode: 0o755 },
    { name: `${top}/bin/npm`, type: '2', linkname: '../lib/node_modules/npm/bin/npm-cli.js' },
    { name: `${top}/README.md`, body: 'node\n' },
  ]);
}

/** The Caddy archive's layout: `caddy` at the top with its licence and readme. */
export const caddyTar = (binary: Uint8Array): Uint8Array =>
  tarOf([{ name: 'LICENSE', body: 'Apache-2.0\n' }, { name: 'README.md', body: 'caddy\n' }, { name: 'caddy', body: binary, mode: 0o755 }]);

export const gz = (bytes: Uint8Array): Uint8Array => gzipSync(bytes);

/** A copy of `tar` with the header block at `offset` edited and its checksum written again. */
export function patchHeader(tar: Uint8Array, offset: number, edit: (header: Uint8Array) => void): Uint8Array {
  const out = Uint8Array.from(tar);
  const header = out.subarray(offset, offset + BLOCK);
  edit(header);
  header.fill(0x20, 148, 156);
  let sum = 0;
  for (const b of header) sum += b;
  header.set(new TextEncoder().encode(sum.toString(8).padStart(6, '0')), 148);
  header[154] = 0;
  header[155] = 0x20;
  return out;
}
