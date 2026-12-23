// KBOX-4: which filesystem failures mean "there is no file at this path". Everything else is a fault, and a fault is never absence.

/** The OS codes of a path that leads to no file: it does not exist (ENOENT), or a component of it is not a directory (ENOTDIR). */
const ABSENT: ReadonlySet<string> = new Set(['ENOENT', 'ENOTDIR']);

/** True only for an OS code that says the file is not there; a permission fault, EIO, a symlink loop or no code at all is not absence. */
export function isAbsence(code: string | undefined): boolean {
  return code !== undefined && ABSENT.has(code);
}
