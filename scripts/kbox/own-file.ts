// The files `kbox` keeps for itself: 0600 in a folder 0700, both ours and neither a symbolic link, and written complete or not at all.
import { randomBytes } from 'node:crypto';
import { closeSync, constants, fstatSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, rmSync, writeSync } from 'node:fs';
import type { Stats } from 'node:fs';
import { dirname } from 'node:path';
import { osErrorCode } from '../../src/pure/errors.ts';

export type Read = { readonly kind: 'text'; readonly text: string } | { readonly kind: 'none' } | { readonly kind: 'unusable'; readonly why: string };

export type Saved = { readonly ok: true } | { readonly ok: false; readonly why: string };

const unusable = (why: string): Read => ({ kind: 'unusable', why });

/** Why a file or folder of ours may not be trusted; undefined when it may. */
function unsafe(path: string, stats: Stats, wanted: 'file' | 'folder'): string | undefined {
  if (wanted === 'file' ? !stats.isFile() : !stats.isDirectory()) return `${path} is not a plain ${wanted}`;
  if (stats.uid !== process.getuid?.()) return `${path} belongs to another user`;
  if ((stats.mode & 0o077) !== 0) return `${path} is open to others: run chmod ${wanted === 'file' ? '600' : '700'} ${path}`;
  return undefined;
}

/** The entry at `path` itself, a link not followed; undefined when there is none. */
const entry = (path: string): Stats | undefined => lstatSync(path, { throwIfNoEntry: false });

export function readOwn(path: string): Read {
  try {
    const folder = dirname(path);
    const dir = entry(folder);
    if (dir === undefined) return { kind: 'none' };
    const badDir = unsafe(folder, dir, 'folder');
    if (badDir !== undefined) return unusable(badDir);
    const file = entry(path);
    if (file === undefined) return { kind: 'none' };
    const badFile = unsafe(path, file, 'file');
    if (badFile !== undefined) return unusable(badFile);
    const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    try {
      const badOpened = unsafe(path, fstatSync(fd), 'file');
      return badOpened === undefined ? { kind: 'text', text: readFileSync(fd, 'utf8') } : unusable(badOpened);
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    return unusable(`${path} could not be read (${osErrorCode(error) ?? 'unknown fault'})`);
  }
}

/** Writes `text` at `path`, complete or not at all. `new` never writes over a file that is there; `replace` does. */
export function writeOwn(path: string, text: string, over: 'new' | 'replace'): Saved {
  try {
    const folder = dirname(path);
    mkdirSync(folder, { recursive: true, mode: 0o700 });
    const dir = entry(folder);
    const bad = dir === undefined ? `${folder} is not there` : unsafe(folder, dir, 'folder');
    if (bad !== undefined) return { ok: false, why: bad };
    const temp = `${path}.${randomBytes(6).toString('hex')}.new`;
    try {
      const fd = openSync(temp, 'wx', 0o600);
      try {
        const bytes = Buffer.from(text);
        for (let done = 0; done < bytes.length; ) done += writeSync(fd, bytes, done);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      // A link, not a rename, for a new file: it fails where a file is already there.
      if (over === 'new') linkSync(temp, path);
      else renameSync(temp, path);
    } finally {
      rmSync(temp, { force: true });
    }
    const opened = openSync(folder, constants.O_RDONLY);
    try {
      fsyncSync(opened);
    } finally {
      closeSync(opened);
    }
    return { ok: true };
  } catch (error) {
    return { ok: false, why: `${path} could not be written (${osErrorCode(error) ?? 'unknown fault'})` };
  }
}

/** Moves a file of ours aside to a name nothing has; `none` when there is no such file. */
export function setAside(path: string, aside: string): Saved | { readonly ok: true; readonly none: true } {
  try {
    if (entry(path) === undefined) return { ok: true, none: true };
    linkSync(path, aside);
    rmSync(path);
    return { ok: true };
  } catch (error) {
    return { ok: false, why: `${path} could not be moved to ${aside} (${osErrorCode(error) ?? 'unknown fault'})` };
  }
}
