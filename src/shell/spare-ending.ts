// KBOX-74: how a deletion sees and ends a key's spares. A spare is a live value of the deletion while it is not `proven` and its file is in the
// vault; the box ends it only when it is bound (a platform key id) on an entry with spare control (`setStatus` `inactive`), and the owner ends every
// other one. `enderOf` (KBOX-51) is a generation's ender and is never asked about a spare.
import type { SpareStatusOutcome } from '../ports/issuer.ts';
import type { Lent } from '../ports/types.ts';
import type { Vault } from '../ports/vault.ts';
import { spareRef } from '../pure/spares.ts';
import { revokeTargetOf } from './revoke-confirm.ts';
import type { RevokeTarget } from './revoke-confirm.ts';
import type { PlatformKit } from './rotation-ports.ts';
import type { KeyHead, KeyInfo } from './rotation-store.ts';
import type { Spare, SpareStore } from './spare-store.ts';

/** The answers of the platform that the deletion tries again on its own backoff; `done` and `absent` count as ended. */
export const RETRIED: readonly SpareStatusOutcome[] = ['refused', 'master_refused', 'unreachable'];

/** The key's spares that count as live values of its deletion: not `proven`, with a value file in the vault (every other status included). */
export function liveSparesOf(spares: Pick<SpareStore, 'list'>, vault: Pick<Vault, 'generations'>, keyref: string): readonly Spare[] {
  const files = new Set(vault.generations(spareRef(keyref)));
  return spares.list(keyref).filter((s) => s.status !== 'proven' && files.has(s.seq));
}

/** Whether the box itself ends this spare: it is bound, and its entry has spare control. Any other spare is the owner's to end. */
export const endedByBox = (kit: PlatformKit, spare: Pick<Spare, 'platformKeyId'>): boolean => kit.spares !== undefined && spare.platformKeyId !== null;

/** What a spare is asked about with: its platform key id, its value file and the key's location (the generations' own location is the key's). */
export function spareTargetOf(vault: Pick<Vault, 'lend'>, head: Pick<KeyHead, 'keyref' | 'platform'>, info: KeyInfo | undefined, kit: PlatformKit, spare: Spare, master: Lent): RevokeTarget {
  return revokeTargetOf(vault, { keyref: spareRef(head.keyref), platform: head.platform }, info, kit, { gen: spare.seq, platformKeyId: spare.platformKeyId, location: info?.location ?? {} }, master);
}

export interface SpareEnding {
  readonly spare: Spare;
  readonly outcome: SpareStatusOutcome;
}

/**
 * Sets every spare the box ends `inactive`, one call each, in order, and answers each outcome. A throw (the master unreadable, the one thing
 * the port does not answer as an outcome, KBOX-72) is not caught here: it is the deletion step's own failure.
 */
export async function endSpares(kit: PlatformKit, spares: readonly Spare[], master: Lent): Promise<readonly SpareEnding[]> {
  const control = kit.spares;
  const ended: SpareEnding[] = [];
  if (control === undefined) return ended;
  for (const spare of spares) {
    if (spare.platformKeyId === null) continue;
    ended.push({ spare, outcome: await control.setStatus(spare.platformKeyId, 'inactive', master) });
  }
  return ended;
}
