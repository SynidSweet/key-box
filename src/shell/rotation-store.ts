// KBOX-51, KBOX-34: the rotation state in meta.db: runs (one active per key, structurally), generations, destination receipts,
// deliveries and the orphan notices already sent. Names, ids and numbers only: no column here can hold a value. The tables are
// created by `openMetaDatabase` (meta-schema.ts, KBOX-56), so a box without a domain has them too.
import type { DatabaseSync } from 'node:sqlite';
import type { Clock } from '../ports/clock.ts';
import type { EventSignal } from '../ports/events.ts';
import type { KeyClass, KeyLocation, PlatformKeyId } from '../ports/types.ts';
import { ApiError } from '../pure/errors.ts';
import { sameLocation } from '../pure/location.ts';
import { insertEvent } from './events.ts';
import { inTransaction } from './db.ts';
import { isDeleting } from './deletion-store.ts';
import { returnSpareIn, takeSpareIn } from './spare-store.ts';
import type { LiveGeneration, MetaKey } from '../ports/meta.ts';
import type { Step } from '../pure/rotation-machine.ts';

export type RunState = Step | 'rolling_back' | 'done' | 'failed' | 'abandoned';
export type RunOrigin = 'schedule' | 'owner' | 'agent' | 'approval' | 'paste' | 'create' | 'reconcile' | 'delete' | 'spare';
export type GenStatus = 'pending' | 'current' | 'grace' | 'retired' | 'failed';

/** `rotation_receipts.pushed`: the intent is written (the push may or may not have applied), the push applied, or the destination refused it (applied nothing). */
const PUSH_MAYBE = 1;
const PUSH_DONE = 2;
const PUSH_REFUSED = 3;

export interface RunRow {
  readonly runId: string;
  readonly keyref: string;
  readonly state: RunState;
  readonly genOld: number;
  readonly genNew: number;
  readonly intentName: string;
  readonly origin: RunOrigin;
  readonly openedAt: number;
  /** When the run's wait ends (column `revoke_at`): the end of grace, or for a box-made key also the end of its publish lead (KBOX-55). */
  readonly waitUntil: number | null;
  readonly attempts: number;
  readonly failedStep: string | null;
  readonly reasonCode: string | null;
  readonly failedNotified: boolean;
  readonly stillOnNotified: boolean;
  /** When the fault happened (KBOX-52 counts the 24 hours from here); set on every failed run. */
  readonly failedAt: number | null;
}

export interface GenRow {
  readonly keyref: string;
  readonly gen: number;
  readonly status: GenStatus;
  readonly platformKeyId: PlatformKeyId | null;
  readonly location: KeyLocation;
  /** When an STS exchange signed with this generation first succeeded (KBOX-55, KBOX-56 migration 2); null until then. */
  readonly provedAt: number | null;
}

/** A generation as written: `provedAt` is set only by `markProved` and `clearProved`, never by `putGen`. */
export type NewGen = Omit<GenRow, 'provedAt'>;

export interface KeyInfo {
  readonly scopeItems: readonly string[];
  readonly location: KeyLocation;
  readonly rotatedAt: number;
  readonly markAdmin: boolean;
  /** The read call the key's verification makes (KBOX-40, KBOX-56); absent until a paste chose one. */
  readonly verifyHint?: string;
}

export interface KeyHead {
  readonly keyref: string;
  readonly platform: string;
  readonly name: string;
  readonly projects: readonly string[];
  readonly class: KeyClass;
  readonly status: MetaKey['status'];
  readonly genCurrent: number;
  readonly rotateEveryDays: number;
  readonly graceHours: number;
  readonly expiresAt: number | null;
  readonly rotatedAt: number;
}

export interface DestinationRow {
  readonly kind: string;
  readonly target: string;
  readonly readable_by: 'api' | 'runtime';
}

interface HeadStored {
  readonly keyref: string;
  readonly platform: string;
  readonly name: string;
  readonly projects_json: string;
  readonly class: KeyClass;
  readonly status: MetaKey['status'];
  readonly gen_current: number;
  readonly rotate_every_days: number;
  readonly grace_hours: number;
  readonly expires_at: number | null;
  readonly rotated_at: number | null;
}

const HEAD_SELECT =
  'SELECT k.keyref, k.platform, k.name, k.projects_json, k.class, k.status, k.gen_current, k.rotate_every_days, k.grace_hours, k.expires_at, r.rotated_at FROM keys k LEFT JOIN rotation_keys r ON r.keyref = k.keyref';

const toHead = (k: HeadStored): KeyHead => ({
  keyref: k.keyref,
  platform: k.platform,
  name: k.name,
  projects: JSON.parse(k.projects_json) as string[],
  class: k.class,
  status: k.status,
  genCurrent: k.gen_current,
  rotateEveryDays: k.rotate_every_days,
  graceHours: k.grace_hours,
  expiresAt: k.expires_at,
  rotatedAt: k.rotated_at ?? 0,
});

const pushedCode = (pushed: true | 'refused' | undefined): number | null => (pushed === true ? PUSH_DONE : pushed === 'refused' ? PUSH_REFUSED : null);
const pushedOf = (code: number): Receipt['pushed'] => (code === PUSH_DONE ? true : code === PUSH_REFUSED ? 'refused' : 'maybe');

export interface Receipt {
  readonly runId: string;
  readonly kind: string;
  readonly target: string;
  readonly version: string | null;
  /**
   * `maybe` from the intent written before the push until it answered, or when it never did; `true` when it applied; `refused` when the
   * destination answered that it applied nothing. A rollback undoes `maybe` and `true` and leaves `refused` alone: it holds nothing.
   */
  readonly pushed: 'maybe' | 'refused' | true;
  /**
   * The intent of a redeploy was written before it was called (review N1): a deploy may have started and may run the new value, whatever the
   * redeploy answered. A rollback redeploys the old value wherever this is set, and the new key is not revoked until that deploy is ready.
   */
  readonly redeployIntended: boolean;
  readonly rollbackNotified: boolean;
}

export interface DeliveryRow {
  readonly deliveryId: string;
  readonly keyref: string;
  readonly project: string;
  readonly name: string;
  readonly gen: number;
  readonly createdAt: number;
  readonly ackedAt: number | null;
  readonly notified: boolean;
}

export interface NewRun {
  readonly runId: string;
  readonly keyref: string;
  readonly state: RunState;
  readonly genOld: number;
  readonly genNew: number;
  readonly intentName: string;
  readonly origin: RunOrigin;
}

/** What may change on a run after it is opened. */
export interface RunPatch {
  readonly state?: RunState;
  readonly waitUntil?: number;
  readonly attempts?: number;
  readonly failedStep?: string;
  readonly reasonCode?: string;
  readonly failedNotified?: true;
  readonly stillOnNotified?: true;
  readonly failedAt?: number;
}

interface RunStored {
  readonly run_id: string;
  readonly keyref: string;
  readonly state: RunState;
  readonly gen_old: number;
  readonly gen_new: number;
  readonly intent_name: string;
  readonly origin: RunOrigin;
  readonly opened_at: number;
  readonly revoke_at: number | null;
  readonly attempts: number;
  readonly failed_step: string | null;
  readonly reason_code: string | null;
  readonly failed_notified: number;
  readonly still_on_notified: number;
  readonly failed_at: number | null;
}

const toRun = (r: RunStored): RunRow => ({
  runId: r.run_id,
  keyref: r.keyref,
  state: r.state,
  genOld: r.gen_old,
  genNew: r.gen_new,
  intentName: r.intent_name,
  origin: r.origin,
  openedAt: r.opened_at,
  waitUntil: r.revoke_at,
  attempts: r.attempts,
  failedStep: r.failed_step,
  reasonCode: r.reason_code,
  failedNotified: r.failed_notified === 1,
  stillOnNotified: r.still_on_notified === 1,
  failedAt: r.failed_at,
});

interface GenStored {
  readonly keyref: string;
  readonly gen: number;
  readonly status: GenStatus;
  readonly platform_key_id: string | null;
  readonly region: string | null;
  readonly project: string | null;
  readonly proved_at: number | null;
}

/**
 * KBOX-51 step 10 as amended: a lingering generation (alias `g`, its key's row `k`): `grace`, not the key's current one, and neither the old nor
 * the new generation of an active run of its key. It may still work at its platform and no run owns it: the proof watch settles it and
 * `GET /api/meta` counts it (`old_unproven`, KBOX-30). The one home of that definition.
 */
const LINGERING = `g.status = 'grace' AND g.gen <> k.gen_current AND NOT EXISTS (
  SELECT 1 FROM rotation_runs r WHERE r.keyref = g.keyref AND r.state NOT IN ('done','failed','abandoned') AND g.gen IN (r.gen_old, r.gen_new))`;

/** KBOX-30: the number of lingering generations of each key that has any, read straight from meta.db (computed, never stored). */
export function oldUnprovenCounts(db: DatabaseSync): ReadonlyMap<string, number> {
  const rows = db.prepare(`SELECT g.keyref AS keyref, count(*) AS n FROM rotation_gens g JOIN keys k ON k.keyref = g.keyref WHERE ${LINGERING} GROUP BY g.keyref`).all() as unknown as { keyref: string; n: number }[];
  return new Map(rows.map((r) => [r.keyref, r.n]));
}

/** KBOX-30: each key's current, grace and pending generations in generation order, with the platform's own key id, read straight from meta.db (computed, never stored). */
export function liveGenerations(db: DatabaseSync): ReadonlyMap<string, readonly LiveGeneration[]> {
  const rows = db.prepare(`SELECT keyref, gen, status, platform_key_id FROM rotation_gens WHERE status IN ('current','grace','pending') ORDER BY keyref, gen`).all() as unknown as { keyref: string; gen: number; status: LiveGeneration['status']; platform_key_id: string | null }[];
  const byKey = new Map<string, LiveGeneration[]>();
  for (const r of rows) byKey.set(r.keyref, [...(byKey.get(r.keyref) ?? []), { gen: r.gen, status: r.status, platform_key_id: r.platform_key_id }]);
  return byKey;
}

const locationOf = (region: string | null, project: string | null): KeyLocation => ({ ...(region === null ? {} : { region }), ...(project === null ? {} : { project }) });
const toGen = (g: GenStored): GenRow => ({ keyref: g.keyref, gen: g.gen, status: g.status, platformKeyId: g.platform_key_id, location: locationOf(g.region, g.project), provedAt: g.proved_at });

export interface RotationStore {
  /** Opens a run. A second active run for the key is `conflict` (the unique index, not a check). Writes `rotation.state`. */
  openRun(run: NewRun): RunRow;
  run(runId: string): RunRow | undefined;
  /** Runs that are not done, failed or abandoned. */
  activeRuns(): readonly RunRow[];
  /** The key's active run, if one is working or waiting. */
  activeRunOf(keyref: string): RunRow | undefined;
  /** Runs, in any state, whose intent name a platform key may carry. */
  runs(): readonly RunRow[];
  update(runId: string, patch: RunPatch): RunRow;

  /** Writes the key's rotation record. A record that exists keeps its location: another one is `conflict` (`location_immutable`) and nothing is written (KBOX-57). */
  putKeyInfo(keyref: string, info: KeyInfo): void;
  /** True when a `keys` or a `rotation_keys` row holds the reference (KBOX-57: a key elsewhere is a new key, never this one moved). */
  keyExists(keyref: string): boolean;
  keyInfo(keyref: string): KeyInfo | undefined;
  /** Stores which read call the key's verification makes; `not_found` when the key has no rotation record. */
  setVerifyHint(keyref: string, hint: string): void;
  /** The key's own row, with what rotation needs of its rotation record. */
  key(keyref: string): KeyHead | undefined;
  keys(): readonly KeyHead[];
  /** The key's destinations as the snapshot shows them. */
  destinationsOf(keyref: string): readonly DestinationRow[];
  /** Sets the status the snapshot shows (and the current generation) and writes `key.changed`. */
  setStatus(keyref: string, status: MetaKey['status'], genCurrent?: number): void;
  markRotated(keyref: string, at: number): void;
  /** KBOX-60: the key's schedule (`rotate_every_days`, `grace_hours`) and its `key.changed`, in one transaction. `not_found` for no such key; nothing else is touched. */
  setSchedule(keyref: string, rotateEveryDays: number, graceHours: number): void;
  /**
   * KBOX-60: a demote in one transaction: the owner's mark is cleared, the key is stored with class `to`, a fall to `ordinary` drops the key's
   * grants (its allow rules stay), and `key.changed` is written. `not_found` for no such key.
   */
  demoteKey(keyref: string, to: KeyClass): void;

  putGen(gen: NewGen): void;
  /**
   * KBOX-71 (f), KBOX-68: in one transaction, `putGen`'s statement for the pending generation, the spare `claimed` by the run becoming `taken`
   * with this generation, and exactly one `key.changed` (revision 8). A spare no longer claimed by the run throws `conflict` `spare_moved` and
   * nothing is written.
   */
  putSpareGen(gen: NewGen & { readonly status: 'pending' }, spare: { readonly seq: number; readonly runId: string }): void;
  /**
   * KBOX-71, the return before any push (KBOX-17 as amended): in one transaction the generation becomes `failed`, the spare `taken` with it goes
   * back to `held`, and one `key.changed` is written. `not_found` for no such generation; a spare not taken with it throws `conflict` `spare_moved`.
   */
  failSpareGen(keyref: string, gen: number, seq: number): void;
  /** KBOX-71 cleanup: the key's `expires_at` (KBOX-52), with its `key.changed`, only when the stored value differs. True when it was written. */
  setExpiry(keyref: string, expiresAt: number | null): boolean;
  /** Records the first successful STS exchange signed with the generation: writes only while `provedAt` is null, so a second call keeps the first time. `not_found` for no such generation. */
  markProved(keyref: string, gen: number, at: number): void;
  /** Sets `provedAt` back to null (a rotation that fails `jwks_not_taken` leaves the current generation unproven). `not_found` for no such generation. */
  clearProved(keyref: string, gen: number): void;
  gen(keyref: string, gen: number): GenRow | undefined;
  gens(keyref: string): readonly GenRow[];
  setGenStatus(keyref: string, gen: number, status: GenStatus): void;
  /** KBOX-51 step 10 as amended: every lingering generation (grace, not current, owned by no active run), by key and generation. */
  lingering(): readonly GenRow[];
  /**
   * KBOX-51 step 10 as amended, the proof watch's retire: in one transaction the generation is read again and marked `retired` (with its
   * `key.changed`) only while it still lingers and its key has no open deletion (KBOX-62). True when it was retired; nothing changes otherwise.
   */
  retireProven(keyref: string, gen: number): boolean;
  /** The highest generation number ever used, 0 for a key with none. */
  topGen(keyref: string): number;
  generationIdKnown(platformKeyId: string): boolean;

  /**
   * The intent written BEFORE a push: the destination may hold the new value from here on, whatever the push answers. Answers whether this
   * push is the only one that could have applied (no receipt yet, or a refused one); false when an earlier attempt of the run, whose receipt
   * is `maybe` or `true`, may have: a `refused` answer to this push then proves nothing about that one and is not recorded.
   */
  intendPush(runId: string, kind: string, target: string): boolean;
  /** The intent written BEFORE a redeploy, on the receipt of the push it follows (`internal` when that push's intent is missing). */
  intendRedeploy(runId: string, kind: string, target: string): void;
  /** Patches a receipt whose intent was written (`internal` otherwise). */
  putReceipt(runId: string, kind: string, target: string, patch: { readonly version?: string; readonly pushed?: true | 'refused'; readonly rollbackNotified?: true }): void;
  receipts(runId: string): readonly Receipt[];

  /** True the first time for an id: one notice per stray key. */
  firstOrphanNotice(platformKeyId: string): boolean;

  putDelivery(row: Omit<DeliveryRow, 'ackedAt' | 'notified'>): void;
  deliveries(): readonly DeliveryRow[];
  delivery(deliveryId: string): DeliveryRow | undefined;
  ackDelivery(deliveryId: string, at: number): void;
  markDeliveryNotified(deliveryId: string): void;
}

/**
 * A key's stored scope, location and options (`rotation_keys`), read straight from meta.db with no store instance: what the platform source
 * reads of a master row (KBOX-57). Undefined when the key has no such row.
 */
export function readKeyInfo(db: DatabaseSync, keyref: string): KeyInfo | undefined {
  const r = db.prepare('SELECT scope_json, region, project, rotated_at, mark_admin, verify_hint FROM rotation_keys WHERE keyref = ?').get(keyref) as
    | { scope_json: string; region: string | null; project: string | null; rotated_at: number; mark_admin: number; verify_hint: string | null }
    | undefined;
  return r === undefined ? undefined : { scopeItems: JSON.parse(r.scope_json) as string[], location: locationOf(r.region, r.project), rotatedAt: r.rotated_at, markAdmin: r.mark_admin === 1, ...(r.verify_hint === null ? {} : { verifyHint: r.verify_hint }) };
}

export function createRotationStore(db: DatabaseSync, clock: Clock, hub: EventSignal): RotationStore {
  const write = <T>(work: () => T): T => {
    const result = inTransaction(db, work);
    hub.notify();
    return result;
  };
  const runStored = (runId: string): RunStored | undefined => db.prepare('SELECT * FROM rotation_runs WHERE run_id = ?').get(runId) as RunStored | undefined;
  const keyChanged = (keyref: string): void => void insertEvent(db, clock.now(), 'key.changed', { keyref });
  /** The one statement that writes a generation row (`putGen` and `putSpareGen`); its caller writes the event. */
  const insertGen = (gen: NewGen): void =>
    void db
      .prepare(
        `INSERT INTO rotation_gens (keyref, gen, status, platform_key_id, region, project) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (keyref, gen) DO UPDATE SET status = excluded.status, platform_key_id = excluded.platform_key_id, region = excluded.region, project = excluded.project`,
      )
      .run(gen.keyref, gen.gen, gen.status, gen.platformKeyId, gen.location.region ?? null, gen.location.project ?? null);
  const rotationState = (r: RunStored): void => void insertEvent(db, clock.now(), 'rotation.state', { run_id: r.run_id, keyref: r.keyref, state: r.state, step: r.failed_step ?? r.state });

  const self: RotationStore = {
    openRun(run) {
      return write(() => {
        try {
          db.prepare('INSERT INTO rotation_runs (run_id, keyref, state, gen_old, gen_new, intent_name, origin, opened_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').run(
            run.runId,
            run.keyref,
            run.state,
            run.genOld,
            run.genNew,
            run.intentName,
            run.origin,
            clock.now(),
          );
        } catch (error) {
          if (error instanceof Error && /UNIQUE/i.test(error.message)) throw new ApiError('conflict', 'run_exists');
          throw error;
        }
        const stored = runStored(run.runId);
        if (stored === undefined) throw new ApiError('internal');
        rotationState(stored);
        return toRun(stored);
      });
    },
    run: (runId) => {
      const r = runStored(runId);
      return r === undefined ? undefined : toRun(r);
    },
    activeRuns: () => (db.prepare("SELECT * FROM rotation_runs WHERE state NOT IN ('done','failed','abandoned') ORDER BY opened_at, run_id").all() as unknown as RunStored[]).map(toRun),
    activeRunOf: (keyref) => {
      const r = db.prepare("SELECT * FROM rotation_runs WHERE keyref = ? AND state NOT IN ('done','failed','abandoned')").get(keyref) as RunStored | undefined;
      return r === undefined ? undefined : toRun(r);
    },
    runs: () => (db.prepare('SELECT * FROM rotation_runs ORDER BY opened_at, run_id').all() as unknown as RunStored[]).map(toRun),
    update(runId, patch) {
      return write(() => {
        const before = runStored(runId);
        if (before === undefined) throw new ApiError('not_found');
        db.prepare(
          `UPDATE rotation_runs SET state = ?, revoke_at = ?, attempts = ?, failed_step = ?, reason_code = ?, failed_notified = ?, still_on_notified = ?, failed_at = ? WHERE run_id = ?`,
        ).run(
          patch.state ?? before.state,
          patch.waitUntil ?? before.revoke_at,
          // KBOX-17 (revision 9): the count is the retries of the step the run is in, so a change of state starts it again at 0.
          patch.attempts ?? (patch.state !== undefined && patch.state !== before.state ? 0 : before.attempts),
          patch.failedStep ?? before.failed_step,
          patch.reasonCode ?? before.reason_code,
          patch.failedNotified === true ? 1 : before.failed_notified,
          patch.stillOnNotified === true ? 1 : before.still_on_notified,
          before.failed_at ?? patch.failedAt ?? null,
          runId,
        );
        const after = runStored(runId);
        if (after === undefined) throw new ApiError('internal');
        if (patch.state !== undefined && patch.state !== before.state) rotationState(after);
        return toRun(after);
      });
    },

    putKeyInfo(keyref, info) {
      write(() => {
        const stored = db.prepare('SELECT region, project FROM rotation_keys WHERE keyref = ?').get(keyref) as { region: string | null; project: string | null } | undefined;
        if (stored !== undefined && !sameLocation(locationOf(stored.region, stored.project), info.location)) throw new ApiError('conflict', 'location_immutable');
        db.prepare(
          `INSERT INTO rotation_keys (keyref, scope_json, region, project, rotated_at, mark_admin) VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT (keyref) DO UPDATE SET scope_json = excluded.scope_json, region = excluded.region, project = excluded.project, rotated_at = excluded.rotated_at, mark_admin = excluded.mark_admin`,
        ).run(keyref, JSON.stringify(info.scopeItems), info.location.region ?? null, info.location.project ?? null, info.rotatedAt, info.markAdmin ? 1 : 0);
      });
    },
    keyExists: (keyref) =>
      db.prepare('SELECT 1 AS one FROM keys WHERE keyref = ? UNION ALL SELECT 1 FROM rotation_keys WHERE keyref = ?').get(keyref, keyref) !== undefined,
    keyInfo: (keyref) => readKeyInfo(db, keyref),
    setVerifyHint(keyref, hint) {
      write(() => {
        if (db.prepare('UPDATE rotation_keys SET verify_hint = ? WHERE keyref = ?').run(hint, keyref).changes === 0) throw new ApiError('not_found');
      });
    },
    key: (keyref) => {
      const k = db.prepare(`${HEAD_SELECT} WHERE k.keyref = ?`).get(keyref) as HeadStored | undefined;
      return k === undefined ? undefined : toHead(k);
    },
    keys: () => (db.prepare(`${HEAD_SELECT} ORDER BY k.keyref`).all() as unknown as HeadStored[]).map(toHead),
    destinationsOf: (keyref) => db.prepare('SELECT kind, target, readable_by FROM destinations WHERE keyref = ? ORDER BY kind, target').all(keyref) as unknown as DestinationRow[],
    setStatus(keyref, status, genCurrent) {
      write(() => {
        const done = db.prepare('UPDATE keys SET status = ?, gen_current = coalesce(?, gen_current) WHERE keyref = ?').run(status, genCurrent ?? null, keyref).changes;
        if (done === 0) throw new ApiError('not_found');
        keyChanged(keyref);
      });
    },
    markRotated(keyref, at) {
      write(() => void db.prepare('UPDATE rotation_keys SET rotated_at = ? WHERE keyref = ?').run(at, keyref));
    },
    setSchedule(keyref, rotateEveryDays, graceHours) {
      write(() => {
        if (db.prepare('UPDATE keys SET rotate_every_days = ?, grace_hours = ? WHERE keyref = ?').run(rotateEveryDays, graceHours, keyref).changes === 0) throw new ApiError('not_found');
        keyChanged(keyref);
      });
    },
    demoteKey(keyref, to) {
      write(() => {
        if (db.prepare('UPDATE keys SET class = ? WHERE keyref = ?').run(to, keyref).changes === 0) throw new ApiError('not_found');
        db.prepare('UPDATE rotation_keys SET mark_admin = 0 WHERE keyref = ?').run(keyref);
        if (to === 'ordinary') db.prepare('DELETE FROM grants WHERE keyref = ?').run(keyref);
        keyChanged(keyref);
      });
    },

    putGen(gen) {
      write(() => {
        insertGen(gen);
        // KBOX-33 (revision 8): a pending value is listed in the share file from the write, so the write is one change of the key.
        if (gen.status === 'pending') keyChanged(gen.keyref);
      });
    },
    putSpareGen(gen, spare) {
      write(() => {
        insertGen(gen);
        takeSpareIn(db, clock.now(), gen.keyref, spare.seq, spare.runId, gen.gen);
        keyChanged(gen.keyref);
      });
    },
    failSpareGen(keyref, gen, seq) {
      write(() => {
        if (db.prepare("UPDATE rotation_gens SET status = 'failed' WHERE keyref = ? AND gen = ?").run(keyref, gen).changes === 0) throw new ApiError('not_found');
        returnSpareIn(db, clock.now(), keyref, seq, gen);
        keyChanged(keyref);
      });
    },
    setExpiry(keyref, expiresAt) {
      return write(() => {
        if (db.prepare('UPDATE keys SET expires_at = ? WHERE keyref = ? AND expires_at IS NOT ?').run(expiresAt, keyref, expiresAt).changes === 0) return false;
        keyChanged(keyref);
        return true;
      });
    },
    markProved(keyref, gen, at) {
      write(() => {
        if (db.prepare('SELECT 1 AS one FROM rotation_gens WHERE keyref = ? AND gen = ?').get(keyref, gen) === undefined) throw new ApiError('not_found');
        db.prepare('UPDATE rotation_gens SET proved_at = ? WHERE keyref = ? AND gen = ? AND proved_at IS NULL').run(at, keyref, gen);
      });
    },
    clearProved(keyref, gen) {
      write(() => {
        if (db.prepare('UPDATE rotation_gens SET proved_at = NULL WHERE keyref = ? AND gen = ?').run(keyref, gen).changes === 0) throw new ApiError('not_found');
      });
    },
    gen: (keyref, gen) => {
      const g = db.prepare('SELECT * FROM rotation_gens WHERE keyref = ? AND gen = ?').get(keyref, gen) as GenStored | undefined;
      return g === undefined ? undefined : toGen(g);
    },
    gens: (keyref) => (db.prepare('SELECT * FROM rotation_gens WHERE keyref = ? ORDER BY gen').all(keyref) as unknown as GenStored[]).map(toGen),
    setGenStatus(keyref, gen, status) {
      write(() => {
        if (db.prepare('UPDATE rotation_gens SET status = ? WHERE keyref = ? AND gen = ?').run(status, keyref, gen).changes === 0) throw new ApiError('not_found');
        // A generation going live, into grace or out of it is a change of what the share file lists (KBOX-33): the share writer follows this event.
        keyChanged(keyref);
      });
    },
    lingering: () => (db.prepare(`SELECT g.* FROM rotation_gens g JOIN keys k ON k.keyref = g.keyref WHERE ${LINGERING} ORDER BY g.keyref, g.gen`).all() as unknown as GenStored[]).map(toGen),
    retireProven(keyref, gen) {
      return write(() => {
        const still = db.prepare(`SELECT 1 AS one FROM rotation_gens g JOIN keys k ON k.keyref = g.keyref WHERE g.keyref = ? AND g.gen = ? AND ${LINGERING}`).get(keyref, gen) !== undefined;
        if (!still || isDeleting(db, keyref)) return false;
        db.prepare("UPDATE rotation_gens SET status = 'retired' WHERE keyref = ? AND gen = ?").run(keyref, gen);
        keyChanged(keyref);
        return true;
      });
    },
    topGen: (keyref) => (db.prepare('SELECT coalesce(max(gen), 0) AS g FROM rotation_gens WHERE keyref = ?').get(keyref) as { g: number }).g,
    generationIdKnown: (id) => db.prepare('SELECT 1 AS one FROM rotation_gens WHERE platform_key_id = ?').get(id) !== undefined,

    intendPush(runId, kind, target) {
      return write(() => {
        const prior = db.prepare('SELECT pushed FROM rotation_receipts WHERE run_id = ? AND kind = ? AND target = ?').get(runId, kind, target) as { pushed: number } | undefined;
        if (prior === undefined) {
          db.prepare(`INSERT INTO rotation_receipts (run_id, kind, target, pushed) VALUES (?, ?, ?, ${PUSH_MAYBE})`).run(runId, kind, target);
          return true;
        }
        if (prior.pushed !== PUSH_REFUSED) return false;
        db.prepare(`UPDATE rotation_receipts SET pushed = ${PUSH_MAYBE} WHERE run_id = ? AND kind = ? AND target = ?`).run(runId, kind, target);
        return true;
      });
    },
    intendRedeploy(runId, kind, target) {
      write(() => {
        const changed = db.prepare('UPDATE rotation_receipts SET redeployed = 1 WHERE run_id = ? AND kind = ? AND target = ?').run(runId, kind, target).changes;
        if (changed === 0) throw new ApiError('internal', 'no_intent_receipt');
      });
    },
    putReceipt(runId, kind, target, patch) {
      write(() => {
        const changed = db
          .prepare('UPDATE rotation_receipts SET version = coalesce(?, version), pushed = coalesce(?, pushed), rollback_notified = max(rollback_notified, ?) WHERE run_id = ? AND kind = ? AND target = ?')
          .run(patch.version ?? null, pushedCode(patch.pushed), patch.rollbackNotified === true ? 1 : 0, runId, kind, target).changes;
        // A receipt exists only once its intent was written: a patch without one is a fault of the caller, not a row to invent.
        if (changed === 0) throw new ApiError('internal', 'no_intent_receipt');
      });
    },
    receipts: (runId) =>
      (db.prepare('SELECT * FROM rotation_receipts WHERE run_id = ? ORDER BY kind, target').all(runId) as unknown as { run_id: string; kind: string; target: string; version: string | null; pushed: number; redeployed: number; rollback_notified: number }[]).map(
        (r): Receipt => ({ runId: r.run_id, kind: r.kind, target: r.target, version: r.version, pushed: pushedOf(r.pushed), redeployIntended: r.redeployed === 1, rollbackNotified: r.rollback_notified === 1 }),
      ),

    firstOrphanNotice: (id) => db.prepare('INSERT OR IGNORE INTO orphan_notices (platform_key_id) VALUES (?)').run(id).changes === 1,

    putDelivery(row) {
      write(() => void db.prepare('INSERT OR IGNORE INTO deliveries (delivery_id, keyref, project, name, gen, created_at) VALUES (?, ?, ?, ?, ?, ?)').run(row.deliveryId, row.keyref, row.project, row.name, row.gen, row.createdAt));
    },
    deliveries: () => (db.prepare('SELECT * FROM deliveries ORDER BY created_at, delivery_id').all() as unknown as DeliveryStored[]).map(toDelivery),
    delivery: (id) => {
      const d = db.prepare('SELECT * FROM deliveries WHERE delivery_id = ?').get(id) as DeliveryStored | undefined;
      return d === undefined ? undefined : toDelivery(d);
    },
    ackDelivery(deliveryId, at) {
      write(() => void db.prepare('UPDATE deliveries SET acked_at = coalesce(acked_at, ?) WHERE delivery_id = ?').run(at, deliveryId));
    },
    markDeliveryNotified(deliveryId) {
      write(() => void db.prepare('UPDATE deliveries SET notified = 1 WHERE delivery_id = ?').run(deliveryId));
    },
  };
  return self;
}

interface DeliveryStored {
  readonly delivery_id: string;
  readonly keyref: string;
  readonly project: string;
  readonly name: string;
  readonly gen: number;
  readonly created_at: number;
  readonly acked_at: number | null;
  readonly notified: number;
}

const toDelivery = (d: DeliveryStored): DeliveryRow => ({ deliveryId: d.delivery_id, keyref: d.keyref, project: d.project, name: d.name, gen: d.gen, createdAt: d.created_at, ackedAt: d.acked_at, notified: d.notified === 1 });
