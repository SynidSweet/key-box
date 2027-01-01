// The key list `status` keeps beside the pass (`keys.json`): if the box is gone it cannot be asked which keys it held. Names, classes and
// the platforms' own ids of the live keys; no value, and each member is written by name so that none can slip in.
import { join } from 'node:path';
import type { KeyClass } from '../../src/ports/types.ts';
import { count, list, object, readClass, string } from './answers.ts';
import type { Meta, Reader } from './answers.ts';
import { readOwn, setAside, writeOwn } from './own-file.ts';
import type { Saved } from './own-file.ts';

export interface KeptKey {
  readonly keyref: string;
  readonly platform: string;
  readonly projects: readonly string[];
  readonly class: KeyClass;
  readonly platform_key_ids: readonly string[];
}

export interface KeptList {
  readonly taken_at: number;
  readonly keys: readonly KeptKey[];
}

export const keptOf = (meta: Meta, takenAt: number): KeptList => ({
  taken_at: takenAt,
  keys: meta.keys.map((k) => ({ keyref: k.keyref, platform: k.platform, projects: k.projects, class: k.class, platform_key_ids: k.platformKeyIds })),
});

const readKey: Reader<KeptKey> = (json) => {
  const key = object(json);
  const keyref = string(key?.['keyref']);
  const platform = string(key?.['platform']);
  const projects = list(key?.['projects'], string);
  const klass = readClass(key?.['class']);
  const ids = list(key?.['platform_key_ids'], string);
  return keyref === undefined || platform === undefined || projects === undefined || klass === undefined || ids === undefined ? undefined : { keyref, platform, projects, class: klass, platform_key_ids: ids };
};

function parseKept(text: string): KeptList | undefined {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (error) {
    if (error instanceof SyntaxError) return undefined;
    throw error;
  }
  const top = object(json);
  const takenAt = count(top?.['taken_at']);
  const keys = list(top?.['keys'], readKey);
  return takenAt === undefined || keys === undefined ? undefined : { taken_at: takenAt, keys };
}

const fileIn = (dir: string): string => join(dir, 'keys.json');

export const saveKept = (dir: string, kept: KeptList): Saved => writeOwn(fileIn(dir), `${JSON.stringify(kept)}\n`, 'replace');

export type Kept = { readonly kind: 'list'; readonly list: KeptList } | { readonly kind: 'none' } | { readonly kind: 'unusable'; readonly why: string };

export function loadKept(dir: string): Kept {
  const read = readOwn(fileIn(dir));
  if (read.kind !== 'text') return read;
  const kept = parseKept(read.text);
  return kept === undefined ? { kind: 'unusable', why: `${fileIn(dir)} is not a key list` } : { kind: 'list', list: kept };
}

/**
 * A new pass may be for a new box, whose `status` would write over the list of a stolen or dead one while its keys are still being ended.
 * So connecting keeps the earlier list under its own name. Gives that name, or undefined when there was no list.
 */
export function keepEarlier(dir: string, now: number): { readonly ok: true; readonly path: string | undefined } | { readonly ok: false; readonly why: string } {
  const aside = join(dir, `keys-before-${new Date(now).toISOString().replaceAll(':', '-')}.json`);
  const moved = setAside(fileIn(dir), aside);
  if (!moved.ok) return moved;
  return { ok: true, path: 'none' in moved ? undefined : aside };
}
