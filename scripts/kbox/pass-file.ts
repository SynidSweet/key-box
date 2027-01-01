// The pass on disk: `~/.config/keybox/control` (or `$KBOX_HOME/control`), 0600 in a folder 0700, both ours and neither a symbolic
// link. It is written complete or not at all, and never over a file that is there. The folder is shared with devbox's `keybox-enrol`,
// whose file `pass` is never touched.
import { randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, rmSync, writeSync } from 'node:fs';
import type { Stats } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { osErrorCode } from '../../src/pure/errors.ts';
import { formatPass, parsePass } from './pass.ts';
import type { Pass } from './pass.ts';

export interface PassPlace {
  readonly dir: string;
  readonly file: string;
}

export function passPlace(env: NodeJS.ProcessEnv): PassPlace {
  const dir = resolve(env['KBOX_HOME'] ?? join(env['HOME'] ?? homedir(), '.config', 'keybox'));
  return { dir, file: join(dir, 'control') };
}

export type Loaded = { readonly kind: 'pass'; readonly pass: Pass } | { readonly kind: 'none' } | { readonly kind: 'unusable'; readonly why: string };

const unusable = (why: string): Loaded => ({ kind: 'unusable', why });

/** Why a file or folder of ours may not be trusted with the pass; undefined when it may. */
function unsafe(path: string, stats: Stats, wanted: 'file' | 'folder'): string | undefined {
  if (wanted === 'file' ? !stats.isFile() : !stats.isDirectory()) return `${path} is not a plain ${wanted}`;
  if (stats.uid !== process.getuid?.()) return `${path} belongs to another user`;
  if ((stats.mode & 0o077) !== 0) return `${path} is open to others: run chmod ${wanted === 'file' ? '600' : '700'} ${path}`;
  return undefined;
}

/** The entry at `path` itself, a link not followed; undefined when there is none. */
function entry(path: string): Stats | undefined {
  return lstatSync(path, { throwIfNoEntry: false });
}

export function loadPass(place: PassPlace): Loaded {
  try {
    const dir = entry(place.dir);
    if (dir === undefined) return { kind: 'none' };
    const badDir = unsafe(place.dir, dir, 'folder');
    if (badDir !== undefined) return unusable(badDir);
    const file = entry(place.file);
    if (file === undefined) return { kind: 'none' };
    const badFile = unsafe(place.file, file, 'file');
    if (badFile !== undefined) return unusable(badFile);
    const fd = openSync(place.file, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const badOpened = unsafe(place.file, fstatSync(fd), 'file');
      if (badOpened !== undefined) return unusable(badOpened);
      const pass = parsePass(readFileSync(fd, 'utf8'));
      return pass === undefined ? unusable(`${place.file} is not a pass file`) : { kind: 'pass', pass };
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    return unusable(`${place.file} could not be read (${osErrorCode(error) ?? 'unknown fault'})`);
  }
}

export type Saved = { readonly ok: true } | { readonly ok: false; readonly why: string };

export function savePass(place: PassPlace, pass: Pass): Saved {
  try {
    mkdirSync(place.dir, { recursive: true, mode: 0o700 });
    const dir = entry(place.dir);
    const bad = dir === undefined ? `${place.dir} is not there` : unsafe(place.dir, dir, 'folder');
    if (bad !== undefined) return { ok: false, why: bad };
    const temp = `${place.file}.${randomBytes(6).toString('hex')}.new`;
    try {
      const fd = openSync(temp, 'wx', 0o600);
      try {
        const bytes = Buffer.from(formatPass(pass));
        for (let done = 0; done < bytes.length; ) done += writeSync(fd, bytes, done);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      // A link, not a rename: it fails where a file is already there.
      linkSync(temp, place.file);
    } finally {
      rmSync(temp, { force: true });
    }
    const folder = openSync(place.dir, constants.O_RDONLY);
    try {
      fsyncSync(folder);
    } finally {
      closeSync(folder);
    }
    return { ok: true };
  } catch (error) {
    return { ok: false, why: `${place.file} could not be written (${osErrorCode(error) ?? 'unknown fault'})` };
  }
}

/** Removes the pass; a failure says so, so the user can remove the file. */
export function removePass(place: PassPlace): Saved {
  try {
    rmSync(place.file, { force: true });
    return { ok: true };
  } catch (error) {
    return { ok: false, why: `${place.file} could not be removed (${osErrorCode(error) ?? 'unknown fault'})` };
  }
}
