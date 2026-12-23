// KBOX-69 step 6, the one home of what it decides: which listed platform key a spare's value belongs to, and the two-way check that no other value
// the box holds fits that key too. The spare paste binds a new value with it, and the daily check's rebind (KBOX-73) binds one that was held
// unbound; neither keeps a copy. The platform's hint shows only the start and the end of a key, so one hint can fit more than one value: a
// binding is made only when exactly one listed key fits the value and no other held value fits that key.
import type { ListedSpareKey } from '../ports/issuer.ts';
import { hintMatches } from '../pure/key-hint.ts';
import { spareRef } from '../pure/spares.ts';
import { anyHeld } from './held-values.ts';
import type { HeldAt, HeldValuesDeps } from './held-values.ts';

/** The name prefix reconcile reads as the box's own key (`src/shell/reconcile.ts`): a spare is never bound to such a key. */
const RESERVED_PREFIX = 'kbox_';
export const isReservedName = (name: string): boolean => name.startsWith(RESERVED_PREFIX);

/** An id the adapter would refuse to put in a path (`segment`): a status call on it could never be made, so it is never bound. */
const addressable = (id: string): boolean => id !== '' && id !== '.' && id !== '..';

/** The one listed key (any status) whose hint fits the value, when there is exactly one and its id can be addressed. */
export function uniqueMatch(keys: readonly ListedSpareKey[], value: string): ListedSpareKey | undefined {
  const [only, second] = keys.filter((k) => hintMatches(k.hint, value));
  return only !== undefined && second === undefined && addressable(only.id) ? only : undefined;
}

/**
 * The reverse check: no value the vault holds for the platform's keys (generation files and spare files) fits the candidate's hint. `own` is the
 * file of the spare being bound when it is already stored (the rebind): it fits by construction and is left out. A file that cannot be read fails
 * the check.
 */
export async function noOtherFits(held: HeldValuesDeps, platform: string, candidate: ListedSpareKey, own?: { readonly keyref: string; readonly seq: number }): Promise<boolean> {
  const isOwn = (at: HeldAt): boolean => own !== undefined && at.ref === spareRef(own.keyref) && at.gen === own.seq;
  const found = await anyHeld(held, platform, (stored, at) => !isOwn(at) && hintMatches(candidate.hint, Buffer.from(stored).toString('utf8')));
  return found === 'none';
}
