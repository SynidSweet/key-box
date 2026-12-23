// KBOX-12 (revision 8): does a pasted value equal one the vault already holds for a key of the same platform? A paste of a held value would
// store it as a new generation and step 10 would then end the key every destination uses. The walk covers each key's generation files and its
// spare files (KBOX-69: a value held as a spare is held too). It reads each stored value only inside `Lent.use` and the copy is wiped when `use`
// ends; the answer is closed (`unique`, `duplicate`, `unreadable`) and fails closed.
import { timingSafeEqual } from 'node:crypto';
import type { Lent } from '../ports/types.ts';
import type { Vault } from '../ports/vault.ts';
import { spareRef } from '../pure/spares.ts';
import type { RotationStore } from './rotation-store.ts';

export type HeldVerdict = 'unique' | 'duplicate' | 'unreadable';

/** Which stored file a test is looking at: the vault ref and the generation slot (a spare's `seq`). */
export interface HeldAt {
  readonly ref: string;
  readonly gen: number;
}

/** A test of one stored value; `at` says whose file it is, for a caller that must leave its own file out. */
type HeldTest = (stored: Uint8Array, at: HeldAt) => boolean;

export interface HeldValuesDeps {
  /** The rotation store's own port: every key row (a key being deleted keeps its row until its erase), and the rows of a key's generations. */
  readonly store: Pick<RotationStore, 'keys' | 'gens'>;
  readonly vault: Pick<Vault, 'lend' | 'generations'>;
  /** A fixed code naming a keyref and a generation, never a value. */
  readonly journal?: (code: string) => void;
}

export interface HeldQuery {
  readonly platform: string;
  readonly value: Uint8Array;
  /** The key being rotated; absent for a new key. Its failed-store leftover is not a held value. */
  readonly rotating?: string;
  /** Further values to compare the value with (a paste has none; a spare paste passes the earlier values of the same submit). */
  readonly extra?: readonly Uint8Array[];
}

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && timingSafeEqual(a, b);

export async function checkHeld(deps: HeldValuesDeps, query: HeldQuery): Promise<HeldVerdict> {
  const { value, rotating } = query;
  if ((query.extra ?? []).some((other) => sameBytes(value, other))) return 'duplicate';
  const found = await findHeld(deps, { platform: query.platform, spares: true }, (stored) => sameBytes(value, stored), rotating);
  return found === 'found' ? 'duplicate' : found === 'none' ? 'unique' : 'unreadable';
}

/**
 * KBOX-69 step 6, the reverse check: whether any value the vault holds for the platform's keys (generation files and spare files) passes `fits`.
 * `unreadable` when one cannot be read: the caller cannot say none does.
 */
export const anyHeld = (deps: HeldValuesDeps, platform: string, fits: HeldTest): Promise<'found' | 'none' | 'unreadable'> =>
  findHeld(deps, { platform, spares: true }, fits, undefined);

/**
 * KBOX-73, the proof watch: whether `value` (read only inside `Lent.use`) is held in a generation file of any stored key, of any platform. Spare files are not walked: a
 * value held as a generation is a key in use, a value held as a spare is not. `unreadable` when one cannot be read: the caller cannot say none does.
 */
export const valueInUse = (deps: HeldValuesDeps, value: Lent): Promise<'found' | 'none' | 'unreadable'> =>
  value.use((bytes) => findHeld(deps, { spares: false }, (stored) => sameBytes(bytes, stored), undefined));

/** Which keys the walk covers (all when `platform` is absent) and whether it reads their spare files. */
interface Walk {
  readonly platform?: string;
  readonly spares: boolean;
}

/** The walk: every key it covers, its generation files (but the rotated key's failed-store leftover) and then, when asked, its spare files. */
async function findHeld(deps: HeldValuesDeps, walk: Walk, test: HeldTest, rotating: string | undefined): Promise<'found' | 'none' | 'unreadable'> {
  let heads: ReturnType<HeldValuesDeps['store']['keys']>;
  try {
    heads = deps.store.keys();
  } catch {
    deps.journal?.('held_values_unreadable keys');
    return 'unreadable';
  }
  for (const head of heads) {
    if (walk.platform !== undefined && head.platform !== walk.platform) continue;
    const gens = await checkGens(deps, head.keyref, test, head.keyref === rotating);
    if (gens !== 'none') return gens;
    if (!walk.spares) continue;
    const spares = await checkFiles(deps, spareRef(head.keyref), test, () => false);
    if (spares !== 'none') return spares;
  }
  return 'none';
}

async function checkGens(deps: HeldValuesDeps, keyref: string, test: HeldTest, rotating: boolean): Promise<'found' | 'none' | 'unreadable'> {
  let rows: readonly number[];
  try {
    rows = deps.store.gens(keyref).map((g) => g.gen);
  } catch {
    deps.journal?.(`held_values_unreadable keyref=${keyref}`);
    return 'unreadable';
  }
  const top = rows.reduce((a, b) => Math.max(a, b), 0);
  // The leftover of a failed store (put done, row not): never pushed, so the owner may retry with the same value.
  return checkFiles(deps, keyref, test, (gen) => rotating && !rows.includes(gen) && gen > top);
}

/** Every file the vault lists under `ref` but those `skip` names; the journal names the ref and the generation, never a value. */
async function checkFiles(deps: HeldValuesDeps, ref: string, test: HeldTest, skip: (gen: number) => boolean): Promise<'found' | 'none' | 'unreadable'> {
  let files: readonly number[];
  try {
    files = deps.vault.generations(ref);
  } catch {
    deps.journal?.(`held_values_unreadable keyref=${ref}`);
    return 'unreadable';
  }
  for (const gen of files) {
    if (skip(gen)) continue;
    try {
      if (await deps.vault.lend(ref, gen).use((stored) => Promise.resolve(test(stored, { ref, gen })))) return 'found';
    } catch {
      deps.journal?.(`held_values_unreadable keyref=${ref} gen=${gen}`);
      return 'unreadable';
    }
  }
  return 'none';
}
