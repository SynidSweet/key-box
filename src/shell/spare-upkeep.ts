// KBOX-73: the tick's upkeep of the spare pool, beside `SpareSweep` (release and cleanup, `spare-take.ts`). Four parts, each its own call that the tick
// guards: low water (the box asks the owner for more spares), and the sweep's last three parts (a row whose file is gone is `lost`, the leftover file
// of a `proven` row is deleted, a row whose key was erased is `key_gone`). Every part is idempotent, writes at most one notice of its code per call, and
// puts its work for one key or one ref in its own guard, so a vault or a store that fails for one never stops the rest. No value reaches an audit row.
import type { Audit } from '../ports/audit.ts';
import type { Clock } from '../ports/clock.ts';
import type { EventLog } from '../ports/events.ts';
import type { Vault } from '../ports/vault.ts';
import type { ApiError } from '../pure/errors.ts';
import { unstaggeredDue } from '../pure/scheduler.ts';
import { slotOf } from '../pure/slots.ts';
import { SPARE_NOTICES } from '../pure/schemas.ts';
import { LOW_WATER, LOW_WATER_GAP_MS, spareRef, usableAt } from '../pure/spares.ts';
import type { DeadCode, Expect } from '../pure/spares.ts';
import type { Paste } from './paste.ts';
import type { KeyHead, RotationStore } from './rotation-store.ts';
import type { Spare, SpareStore } from './spare-store.ts';

const HOUR_MS = 3600_000;

/** What the tick sees of the upkeep: one call per part of the schedule. */
export interface SpareUpkeep {
  /** Low water: for each key that has a pool, one `add_spares` task of the box's own when too few spares will still be usable at its next due date. */
  lowWater(): void;
  /** A `held` or `claimed` row with no file becomes `dead` `lost`; one `spare_lost` notice for the call. */
  markLost(): void;
  /** The file of a `proven` row that still has one is deleted (a crash between the proof's transaction and its delete). */
  deleteProvenFiles(): void;
  /** A row of a key that no longer exists becomes `dead` `key_gone` (unless dead or proven already, or taken); one `spare_key_gone` notice for the call. */
  markKeyGone(): void;
}

export interface SpareUpkeepDeps {
  readonly store: Pick<RotationStore, 'key' | 'keys'>;
  readonly spares: Pick<SpareStore, 'list' | 'inStatus' | 'transition'>;
  readonly vault: Pick<Vault, 'generations' | 'retire'>;
  /** The paste flow's slot queries and its `open`; low water opens the box's own task through it and never takes a pending one over. */
  readonly paste: Pick<Paste, 'hasPending' | 'lastBoxOpenedAt' | 'open'>;
  /** The refusal `POST /api/spares` would give for the key (`SparePaste.openRefusal`): a key with one is not asked. */
  readonly refusal: (keyref: string) => ApiError | undefined;
  readonly clock: Clock;
  readonly audit: Audit;
  readonly events: EventLog;
  /** Runs one piece of work for a subject (a keyref): a throw is reported against the subject and the next piece goes on (`rotation.ts`' `scheduled`). */
  readonly guard: (subject: string, work: () => void) => void;
}

/** The status a transition out of this row starts from, or undefined for a status that is never marked dead by a sweep. */
function expectOf(spare: Spare): Expect | undefined {
  switch (spare.status) {
    case 'held':
    case 'settling':
      return { status: spare.status };
    case 'claimed':
      return spare.runId === null ? undefined : { status: 'claimed', runId: spare.runId };
    case 'taken':
    case 'dead':
    case 'proven':
      return undefined;
  }
}

export function createSpareUpkeep(deps: SpareUpkeepDeps): SpareUpkeep {
  const { store, spares, vault } = deps;
  const now = (): number => deps.clock.now();

  /** Every row of the statuses, grouped by key: one guard and one vault listing per key. */
  function byKey(rows: readonly Spare[]): ReadonlyMap<string, readonly Spare[]> {
    const groups = new Map<string, Spare[]>();
    for (const row of rows) groups.set(row.keyref, [...(groups.get(row.keyref) ?? []), row]);
    return groups;
  }

  /**
   * The rows of the statuses that a check marks dead with `code`: the compare-and-set on the status read, the audit row, and one notice for the call
   * when any row moved. The notice is sent even when a later audit write throws, so a row marked dead (which no later sweep sees again) is never left unnoticed.
   */
  function markDead(statuses: readonly Spare['status'][], code: DeadCode, notice: 'spare_lost' | 'spare_key_gone', wanted: (spare: Spare) => boolean): void {
    let marked = 0;
    try {
      for (const [keyref, rows] of byKey(statuses.flatMap((status) => spares.inStatus(status)))) {
        deps.guard(keyref, () => {
          for (const spare of rows) {
            const from = expectOf(spare);
            if (from === undefined || !wanted(spare)) continue;
            if (!spares.transition(keyref, spare.seq, from, { status: 'dead', code })) continue;
            marked += 1;
            deps.audit.append({ action: 'spare.dead', subject: keyref, at: now(), detail: { seq: spare.seq, code } });
          }
        });
      }
    } finally {
      if (marked > 0) deps.events.append('box.notice', { code: notice, text: SPARE_NOTICES[notice] });
    }
  }

  /** KBOX-73, low water, for one key: the pool is counted at the key's next due date (KBOX-52, unstaggered, and no earlier than now). */
  function lowWaterOf(key: KeyHead): void {
    const rows = spares.list(key.keyref);
    // A key has a pool once it has ever had a spare row; and only while the ask would not be refused as `POST /api/spares` refuses it.
    if (rows.length === 0 || deps.refusal(key.keyref) !== undefined) return;
    const at = Math.max(now(), dueOf(key));
    if (rows.filter((spare) => usableAt(spare, at, key.graceHours * HOUR_MS)).length >= LOW_WATER) return;
    const action = { kind: 'add_spares', keyref: key.keyref } as const;
    const slot = slotOf(action);
    // A pending task of the key stands for the ask, whoever opened it; so the box never opens into an occupied slot and never takes one over.
    if (deps.paste.hasPending(slot)) return;
    const last = deps.paste.lastBoxOpenedAt(slot);
    if (last !== undefined && now() - last <= LOW_WATER_GAP_MS) return;
    deps.paste.open({ action, requester: { kind: 'box' } });
  }

  return {
    lowWater() {
      for (const key of store.keys()) deps.guard(key.keyref, () => lowWaterOf(key));
    },

    markLost() {
      // One listing of a key's directory serves every row of the key in this call.
      const listings = new Map<string, readonly number[]>();
      markDead(['held', 'claimed'], 'lost', 'spare_lost', (spare) => {
        const files = listings.get(spare.keyref) ?? vault.generations(spareRef(spare.keyref));
        listings.set(spare.keyref, files);
        return !files.includes(spare.seq);
      });
    },

    deleteProvenFiles() {
      for (const [keyref, rows] of byKey(spares.inStatus('proven'))) {
        deps.guard(keyref, () => {
          const files = vault.generations(spareRef(keyref));
          for (const spare of rows) if (files.includes(spare.seq)) vault.retire(spareRef(keyref), spare.seq);
        });
      }
    },

    markKeyGone() {
      const gone = new Map<string, boolean>();
      markDead(['held', 'settling', 'claimed'], 'key_gone', 'spare_key_gone', (spare) => {
        const known = gone.get(spare.keyref);
        if (known !== undefined) return known;
        const erased = store.key(spare.keyref) === undefined;
        gone.set(spare.keyref, erased);
        return erased;
      });
    },
  };
}

/** The key's next due date as KBOX-52 gives it before staggering: the earlier of its schedule and its expiry less grace and a day. */
const dueOf = (key: KeyHead): number =>
  unstaggeredDue({ keyref: key.keyref, class: key.class, rotateEveryDays: key.rotateEveryDays, graceHours: key.graceHours, lastRotatedAt: key.rotatedAt, expiresAt: key.expiresAt, manual: false });
