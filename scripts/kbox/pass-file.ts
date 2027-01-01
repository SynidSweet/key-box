// The pass on disk: `~/.config/keybox/control` (or `$KBOX_HOME/control`), an own file (`own-file.ts`) that is never written over. The folder is
// shared with devbox's `keybox-enrol`, whose file `pass` is never touched.
import { rmSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { osErrorCode } from '../../src/pure/errors.ts';
import { readOwn, writeOwn } from './own-file.ts';
import type { Saved } from './own-file.ts';
import { formatPass, parsePass } from './pass.ts';
import type { Pass } from './pass.ts';

export type { Saved };

export interface PassPlace {
  readonly dir: string;
  readonly file: string;
}

export function passPlace(env: NodeJS.ProcessEnv): PassPlace {
  const dir = resolve(env['KBOX_HOME'] ?? join(env['HOME'] ?? homedir(), '.config', 'keybox'));
  return { dir, file: join(dir, 'control') };
}

export type Loaded = { readonly kind: 'pass'; readonly pass: Pass } | { readonly kind: 'none' } | { readonly kind: 'unusable'; readonly why: string };

export function loadPass(place: PassPlace): Loaded {
  const read = readOwn(place.file);
  if (read.kind !== 'text') return read;
  const pass = parsePass(read.text);
  return pass === undefined ? { kind: 'unusable', why: `${place.file} is not a pass file` } : { kind: 'pass', pass };
}

export const savePass = (place: PassPlace, pass: Pass): Saved => writeOwn(place.file, formatPass(pass), 'new');

/** Removes the pass; a failure says so, so the user can remove the file. */
export function removePass(place: PassPlace): Saved {
  try {
    rmSync(place.file, { force: true });
    return { ok: true };
  } catch (error) {
    return { ok: false, why: `${place.file} could not be removed (${osErrorCode(error) ?? 'unknown fault'})` };
  }
}
