// KBOX-68: the spare key pool's store. Every SQL statement that reads or writes `key_spares` is in this file (and its migration). A spare is a
// value the owner pasted ahead of need: its row is here, its value in the vault at `spareRef(keyref)` with the generation slot set to `seq`.
// Every status change is one compare-and-set on the expected status; a change whose expectation no longer holds changes no row.
import type { DatabaseSync } from 'node:sqlite';
import type { Clock } from '../ports/clock.ts';
import type { Vault } from '../ports/vault.ts';
import { ApiError } from '../pure/errors.ts';
import { IN_POOL, POOL_MAX, mayMove, spareRef, takeOrder, usable } from '../pure/spares.ts';
import type { DeadCode, Expect, PlatformState, SpareStatus, Target } from '../pure/spares.ts';
import { inTransaction } from './db.ts';

export interface Spare {
  readonly keyref: string;
  readonly seq: number;
  readonly status: SpareStatus;
  readonly platformKeyId: string | null;
  readonly platformState: PlatformState;
  readonly expiresAt: number | null;
  readonly pasteId: string;
  readonly pastedAt: number;
  readonly runId: string | null;
  readonly takenGen: number | null;
  readonly deadCode: DeadCode | null;
  readonly deadSeenAt: number | null;
  /** When settle step 4 undid the binding (KBOX-72); null: never. The daily rebind skips a spare that has one (KBOX-73). */
  readonly bindUndoneAt: number | null;
  readonly changedAt: number;
}

interface Stored {
  readonly keyref: string;
  readonly seq: number;
  readonly status: SpareStatus;
  readonly platform_key_id: string | null;
  readonly platform_state: PlatformState;
  readonly expires_at: number | null;
  readonly paste_id: string;
  readonly pasted_at: number;
  readonly run_id: string | null;
  readonly taken_gen: number | null;
  readonly dead_code: DeadCode | null;
  readonly dead_seen_at: number | null;
  readonly bind_undone_at: number | null;
  readonly changed_at: number;
}

const toSpare = (r: Stored): Spare => ({
  keyref: r.keyref,
  seq: r.seq,
  status: r.status,
  platformKeyId: r.platform_key_id,
  platformState: r.platform_state,
  expiresAt: r.expires_at,
  pasteId: r.paste_id,
  pastedAt: r.pasted_at,
  runId: r.run_id,
  takenGen: r.taken_gen,
  deadCode: r.dead_code,
  deadSeenAt: r.dead_seen_at,
  bindUndoneAt: r.bind_undone_at,
  changedAt: r.changed_at,
});

export interface NewSpare {
  readonly keyref: string;
  readonly value: Uint8Array;
  readonly pasteId: string;
  readonly platformKeyId?: string;
  readonly platformState?: PlatformState;
  readonly expiresAt?: number;
}

/**
 * What a compare-and-set expects of the row: its status (and the column that status needs), and, from a writer that read the row earlier and
 * must not write over a change made since (the daily check, KBOX-73), the state and the platform key id it read.
 */
export type Expected = Expect & { readonly platformState?: PlatformState; readonly platformKeyId?: string | null };

export interface Rebind {
  readonly platformKeyId: string | null;
  readonly platformState: PlatformState;
  readonly expiresAt: number | null;
  /** The state the caller read: when given, the bind lands only on a row still recording it. */
  readonly ifState?: PlatformState;
}

export type RebindOutcome = 'bound' | 'moved' | 'id_live';

export interface SpareStore {
  /**
   * The row (status `held`, `seq` one past the highest of any status) commits in its own transaction, then the value file is written; a throwing vault has the row deleted in a second one and the error rethrown.
   * `rejected` `pool_full` at `POOL_MAX` live spares; `conflict` `spare_id_live` when a live spare already holds the platform key id.
   */
  insert(input: NewSpare): Spare;
  get(keyref: string, seq: number): Spare | undefined;
  /** Every spare of the key, whatever its status, by `seq`. */
  list(keyref: string): readonly Spare[];
  /** In one transaction: the first usable `held` spare in take order becomes `claimed` by the run (KBOX-71 (b)); none when no spare is usable. */
  claim(keyref: string, runId: string, graceMs: number): Spare | undefined;
  /** One compare-and-set; true when the row moved. A transition KBOX-68 does not list throws `RangeError`. */
  transition(keyref: string, seq: number, from: Expected, to: Target): boolean;
  /**
   * KBOX-73: binds a platform key id, state and expiry by one compare-and-set on `held` with no id yet (and on the state in `ifState`, when given).
   * `bound`; `moved` when the row is not `held` and unbound (it changed, or is bound already), left unchanged; `id_live` when the unique live-id index
   * refuses the id, the row left unbound and unchanged.
   */
  rebind(keyref: string, seq: number, to: Rebind): RebindOutcome;
  /**
   * KBOX-72 settle step 4: clears the binding of a spare that was bound to the wrong platform key, by one compare-and-set on the platform key id
   * itself (`platform_key_id = id`), not on the status, so it lands on a `held`, `settling` or `dead` row alike. The expiry goes with the id (an
   * unbound spare has none), and `bind_undone_at` takes the time in the same statement (KBOX-73: the daily rebind never binds the spare again).
   * True when the row still held that id.
   */
  unbind(keyref: string, seq: number, platformKeyId: string): boolean;
  /** KBOX-73 (the daily check): the expiry the platform lists for the spare's key (null: none), by one compare-and-set on the expected status; true when the row matched. */
  refreshExpiry(keyref: string, seq: number, from: Expected, expiresAt: number | null): boolean;
  /** KBOX-71 (c): what the box knows of the spare at its platform, by one compare-and-set on the expected status; true when the row matched. */
  setPlatformState(keyref: string, seq: number, from: Expected, state: PlatformState): boolean;
  /** Every spare in the status, across all keys (their keys may be gone), by key then `seq`: the tick's sweep reads these. */
  inStatus(status: SpareStatus): readonly Spare[];
  /** Sets or clears the first dead verdict of a `dead` row. */
  markDeadSeen(keyref: string, seq: number, at: number | null): boolean;
  /** Start-up, before the first tick: every `settling` row (its job died with the process) is `held` with `platform_state` `unknown`. Answers how many. */
  returnSettling(): number;
}

/** Only the unique live-id index's refusal: its message names the one column; a primary-key refusal names `keyref, seq`. */
const isLiveIdRefusal = (error: unknown): boolean => error instanceof Error && /UNIQUE constraint failed: key_spares\.platform_key_id\b/i.test(error.message);

const spareMoved = (): ApiError => new ApiError('conflict', 'spare_moved');

/** The one compare-and-set every transition goes through. */
function moveIn(db: DatabaseSync, now: number, keyref: string, seq: number, from: Expected, to: Target): boolean {
  if (!mayMove(from.status, to.status)) throw new RangeError(`a spare does not go from ${from.status} to ${to.status}`);
  const sets = ['status = ?', 'changed_at = ?'];
  const set: (string | number | null)[] = [to.status, now];
  const column = (name: string, value: string | number | null): void => {
    sets.push(`${name} = ?`);
    set.push(value);
  };
  if (to.status === 'claimed') column('run_id', to.runId);
  if (to.status === 'taken') column('taken_gen', to.takenGen);
  if (to.status === 'dead') column('dead_code', to.code);
  if (to.status === 'held') {
    column('run_id', null);
    column('taken_gen', null);
  }
  const { where, guard } = guardOf(keyref, seq, from);
  return Number(db.prepare(`UPDATE key_spares SET ${sets.join(', ')} WHERE ${where}`).run(...set, ...guard).changes) === 1;
}

/**
 * The compare part of every compare-and-set: the row, its expected status, for a claimed row its run, for a taken row its generation, and, when the
 * writer gave them, the state and the platform key id it read (`IS` compares a null id as well).
 */
function guardOf(keyref: string, seq: number, from: Expected): { readonly where: string; readonly guard: readonly (string | number | null)[] } {
  const where = ['keyref = ?', 'seq = ?', 'status = ?'];
  const guard: (string | number | null)[] = [keyref, seq, from.status];
  if (from.platformState !== undefined) {
    where.push('platform_state = ?');
    guard.push(from.platformState);
  }
  if (from.platformKeyId !== undefined) {
    where.push('platform_key_id IS ?');
    guard.push(from.platformKeyId);
  }
  if (from.status === 'claimed') {
    where.push('run_id = ?');
    guard.push(from.runId);
  }
  if (from.status === 'taken') {
    where.push('taken_gen = ?');
    guard.push(from.takenGen);
  }
  return { where: where.join(' AND '), guard };
}

/** In the caller's transaction: `claimed` by this run to `taken` with the generation. A miss throws `conflict` `spare_moved`, so the caller's rows roll back. */
export function takeSpareIn(db: DatabaseSync, now: number, keyref: string, seq: number, runId: string, gen: number): void {
  if (!moveIn(db, now, keyref, seq, { status: 'claimed', runId }, { status: 'taken', takenGen: gen })) throw spareMoved();
}

/** In the caller's transaction: `taken` with this generation back to `held`. A miss throws `conflict` `spare_moved`. */
export function returnSpareIn(db: DatabaseSync, now: number, keyref: string, seq: number, gen: number): void {
  if (!moveIn(db, now, keyref, seq, { status: 'taken', takenGen: gen }, { status: 'held' })) throw spareMoved();
}

/** In the caller's transaction: every `held`, `settling` or `claimed` spare of the key becomes `dead` `key_deleting`. Answers how many. */
export function killSparesIn(db: DatabaseSync, now: number, keyref: string): number {
  const live = IN_POOL.map(() => '?').join(', ');
  return Number(db.prepare(`UPDATE key_spares SET status = 'dead', dead_code = 'key_deleting', changed_at = ? WHERE keyref = ? AND status IN (${live})`).run(now, keyref, ...IN_POOL).changes);
}

/** In the caller's transaction: the listed `dead` spares become `proven`; a row no longer `dead` is skipped. Answers how many moved. */
export function proveSparesIn(db: DatabaseSync, now: number, keyref: string, seqs: readonly number[]): number {
  let moved = 0;
  for (const seq of seqs) if (moveIn(db, now, keyref, seq, { status: 'dead' }, { status: 'proven' })) moved += 1;
  return moved;
}

// KBOX-70: the relay scanner's list of spare values. Every row of `key_spares` that is not `proven` names a value file the vault may hold,
// whatever the row's status and whether or not its key still exists, so this reads rows and never keys.
export interface SpareRow {
  readonly keyref: string;
  readonly seq: number;
}

/** Every spare row not yet `proven`, across all keys, by key then `seq`. A row whose file is missing is still listed: the reader of the file skips it. */
export function liveSpareRows(db: DatabaseSync): readonly SpareRow[] {
  const rows = db.prepare("SELECT keyref, seq FROM key_spares WHERE status <> 'proven' ORDER BY keyref, seq").all() as unknown as SpareRow[];
  return rows.map((r) => ({ keyref: r.keyref, seq: r.seq }));
}

export function createSpareStore(db: DatabaseSync, clock: Clock, vault: Vault): SpareStore {
  const read = (keyref: string, seq: number): Spare | undefined => {
    const r = db.prepare('SELECT * FROM key_spares WHERE keyref = ? AND seq = ?').get(keyref, seq) as Stored | undefined;
    return r === undefined ? undefined : toSpare(r);
  };
  const readAll = (keyref: string): readonly Spare[] => (db.prepare('SELECT * FROM key_spares WHERE keyref = ? ORDER BY seq').all(keyref) as unknown as Stored[]).map(toSpare);

  return {
    get: read,
    list: readAll,
    insert(input) {
      // KBOX-68 write order: the row commits first, then the value file is written; a crash leaves a row without a file, never a file without a row.
      const row = inTransaction(db, () => {
        const now = clock.now();
        const live = IN_POOL.map(() => '?').join(', ');
        const held = (db.prepare(`SELECT count(*) AS n FROM key_spares WHERE keyref = ? AND status IN (${live})`).get(input.keyref, ...IN_POOL) as { n: number }).n;
        if (held >= POOL_MAX) throw new ApiError('rejected', 'pool_full');
        const seq = (db.prepare('SELECT COALESCE(MAX(seq), 0) + 1 AS next FROM key_spares WHERE keyref = ?').get(input.keyref) as { next: number }).next;
        try {
          db.prepare(
            "INSERT INTO key_spares (keyref, seq, status, platform_key_id, platform_state, expires_at, paste_id, pasted_at, changed_at) VALUES (?, ?, 'held', ?, ?, ?, ?, ?, ?)",
          ).run(input.keyref, seq, input.platformKeyId ?? null, input.platformState ?? 'active', input.expiresAt ?? null, input.pasteId, now, now);
        } catch (error) {
          if (isLiveIdRefusal(error)) throw new ApiError('conflict', 'spare_id_live');
          throw error;
        }
        const stored = read(input.keyref, seq);
        if (stored === undefined) throw new RangeError('a spare row was inserted and is not there');
        return stored;
      });
      try {
        vault.put(spareRef(input.keyref), row.seq, input.value);
      } catch (error) {
        inTransaction(db, () => db.prepare('DELETE FROM key_spares WHERE keyref = ? AND seq = ?').run(row.keyref, row.seq));
        throw error;
      }
      return row;
    },
    claim(keyref, runId, graceMs) {
      return inTransaction(db, () => {
        const now = clock.now();
        const first = readAll(keyref)
          .filter((s) => usable(s, now, graceMs))
          .sort(takeOrder)[0];
        if (first === undefined || !moveIn(db, now, keyref, first.seq, { status: 'held' }, { status: 'claimed', runId })) return undefined;
        return read(keyref, first.seq);
      });
    },
    transition: (keyref, seq, from, to) => inTransaction(db, () => moveIn(db, clock.now(), keyref, seq, from, to)),
    unbind: (keyref, seq, platformKeyId) =>
      inTransaction(db, () => {
        const at = clock.now();
        const changes = db
          .prepare('UPDATE key_spares SET platform_key_id = NULL, expires_at = NULL, bind_undone_at = ?, changed_at = ? WHERE keyref = ? AND seq = ? AND platform_key_id = ?')
          .run(at, at, keyref, seq, platformKeyId).changes;
        return Number(changes) === 1;
      }),
    refreshExpiry: (keyref, seq, from, expiresAt) =>
      inTransaction(db, () => {
        const { where, guard } = guardOf(keyref, seq, from);
        return Number(db.prepare(`UPDATE key_spares SET expires_at = ?, changed_at = ? WHERE ${where}`).run(expiresAt, clock.now(), ...guard).changes) === 1;
      }),
    setPlatformState: (keyref, seq, from, state) =>
      inTransaction(db, () => {
        const { where, guard } = guardOf(keyref, seq, from);
        return Number(db.prepare(`UPDATE key_spares SET platform_state = ?, changed_at = ? WHERE ${where}`).run(state, clock.now(), ...guard).changes) === 1;
      }),
    inStatus: (status) => (db.prepare('SELECT * FROM key_spares WHERE status = ? ORDER BY keyref, seq').all(status) as unknown as Stored[]).map(toSpare),
    rebind: (keyref, seq, to) =>
      inTransaction(db, () => {
        try {
          const where = ['keyref = ?', 'seq = ?', "status = 'held'", 'platform_key_id IS NULL'];
          const guard: string[] = [];
          if (to.ifState !== undefined) {
            where.push('platform_state = ?');
            guard.push(to.ifState);
          }
          const changes = db
            .prepare(`UPDATE key_spares SET platform_key_id = ?, platform_state = ?, expires_at = ?, changed_at = ? WHERE ${where.join(' AND ')}`)
            .run(to.platformKeyId, to.platformState, to.expiresAt, clock.now(), keyref, seq, ...guard).changes;
          return Number(changes) === 1 ? 'bound' : 'moved';
        } catch (error) {
          if (isLiveIdRefusal(error)) return 'id_live';
          throw error;
        }
      }),
    markDeadSeen: (keyref, seq, at) =>
      inTransaction(db, () => Number(db.prepare("UPDATE key_spares SET dead_seen_at = ?, changed_at = ? WHERE keyref = ? AND seq = ? AND status = 'dead'").run(at, clock.now(), keyref, seq).changes) === 1),
    returnSettling: () =>
      inTransaction(db, () => Number(db.prepare("UPDATE key_spares SET status = 'held', platform_state = 'unknown', changed_at = ? WHERE status = 'settling'").run(clock.now()).changes)),
  };
}
