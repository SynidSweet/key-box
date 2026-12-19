// KBOX-12 (revision 8): does a pasted value equal one the vault already holds for a key of the same platform? A paste of a held value would
// store it as a new generation and step 10 would then end the key every destination uses. The walk reads each stored value only inside
// `Lent.use` and the copy is wiped when `use` ends; the answer is closed (`unique`, `duplicate`, `unreadable`) and fails closed.
import { timingSafeEqual } from 'node:crypto';
import type { Vault } from '../ports/vault.ts';
import type { RotationStore } from './rotation-store.ts';

export type HeldVerdict = 'unique' | 'duplicate' | 'unreadable';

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
  let heads: ReturnType<HeldValuesDeps['store']['keys']>;
  try {
    heads = deps.store.keys();
  } catch {
    deps.journal?.('held_values_unreadable keys');
    return 'unreadable';
  }
  for (const head of heads) {
    if (head.platform !== query.platform) continue;
    const verdict = await checkKey(deps, head.keyref, value, head.keyref === rotating);
    if (verdict !== 'unique') return verdict;
  }
  return 'unique';
}

async function checkKey(deps: HeldValuesDeps, keyref: string, value: Uint8Array, rotating: boolean): Promise<HeldVerdict> {
  let files: readonly number[];
  try {
    files = deps.vault.generations(keyref);
  } catch {
    deps.journal?.(`held_values_unreadable keyref=${keyref}`);
    return 'unreadable';
  }
  let rows: readonly number[];
  try {
    rows = deps.store.gens(keyref).map((g) => g.gen);
  } catch {
    deps.journal?.(`held_values_unreadable keyref=${keyref}`);
    return 'unreadable';
  }
  const top = rows.reduce((a, b) => Math.max(a, b), 0);
  for (const gen of files) {
    // The leftover of a failed store (put done, row not): never pushed, so the owner may retry with the same value.
    if (rotating && !rows.includes(gen) && gen > top) continue;
    try {
      const same = await deps.vault.lend(keyref, gen).use((stored) => Promise.resolve(sameBytes(value, stored)));
      if (same) return 'duplicate';
    } catch {
      deps.journal?.(`held_values_unreadable keyref=${keyref} gen=${gen}`);
      return 'unreadable';
    }
  }
  return 'unique';
}
