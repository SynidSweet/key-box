// KBOX-68: the spare key pool, the parts that need no database: the vault ref, the closed sets, the take order, the usable test and the transition table.

/** The first segment of every spare's vault ref. The registry refuses a platform called this, so no key's own ref can collide with a spare's. */
export const SPARES_ROOT = 'spares';
/** A key holds at most this many spares in `held`, `settling` or `claimed`. */
export const POOL_MAX = 10;
/** One signed submit imports at most this many values. */
export const SPARES_PER_SUBMIT = 10;
/** A spare must outlive the key's grace by this much to be worth taking (KBOX-71). */
export const SPARE_MARGIN_MS = 2 * 24 * 60 * 60 * 1000;
/** KBOX-71: a run that has made this many spares dead takes no further one (`spares_failing`). */
export const SPARE_DEATHS_PER_RUN = 2;
/** KBOX-71 (e): a spare switched on in this step that the verifier rejects is asked again up to this many times, this far apart. */
export const ACTIVATION_SETTLE_TRIES = 3;
export const ACTIVATION_SETTLE_MS = 10_000;

export const SPARE_STATUSES = ['held', 'settling', 'claimed', 'taken', 'dead', 'proven'] as const;
export type SpareStatus = (typeof SPARE_STATUSES)[number];
export const PLATFORM_STATES = ['active', 'inactive', 'unknown'] as const;
export type PlatformState = (typeof PLATFORM_STATES)[number];
export const DEAD_CODES = ['absent', 'refused', 'verifier_rejected', 'expired', 'archived', 'inactive_outside', 'duplicate', 'lost', 'key_deleting', 'key_gone'] as const;
export type DeadCode = (typeof DEAD_CODES)[number];

/** The spare statuses that count toward `POOL_MAX`. */
export const IN_POOL: readonly SpareStatus[] = ['held', 'settling', 'claimed'];
/** KBOX-71: the deaths a take causes in (c), (d) and (e); the ones `SPARE_DEATHS_PER_RUN` counts. */
export const TAKE_DEATHS: readonly DeadCode[] = ['absent', 'refused', 'duplicate', 'verifier_rejected'];

/** The vault ref of a key's spares; the generation slot is the spare's `seq`. The one place it is composed. */
export const spareRef = (keyref: string): string => `${SPARES_ROOT}/${keyref}`;

/** The status a transition starts from, with the column that guards it (a claimed row's run, a taken row's generation). */
export type Expect = { readonly status: 'held' | 'settling' | 'dead' } | { readonly status: 'claimed'; readonly runId: string } | { readonly status: 'taken'; readonly takenGen: number };
/** The status a transition lands in, with the column that status needs. */
export type Target =
  | { readonly status: 'held' | 'settling' | 'proven' }
  | { readonly status: 'claimed'; readonly runId: string }
  | { readonly status: 'taken'; readonly takenGen: number }
  | { readonly status: 'dead'; readonly code: DeadCode };

const MOVES: Readonly<Record<SpareStatus, readonly SpareStatus[]>> = {
  held: ['settling', 'claimed', 'dead'],
  settling: ['held', 'dead'],
  claimed: ['held', 'taken', 'dead'],
  taken: ['held'],
  dead: ['proven'],
  proven: [],
};

/** Whether KBOX-68 lists the transition `from` to `to`. */
export const mayMove = (from: SpareStatus, to: SpareStatus): boolean => MOVES[from].includes(to);

interface Orderable {
  readonly seq: number;
  readonly expiresAt: number | null;
}

/** KBOX-71 (b): earliest `expires_at` first, none last, then `seq`. */
export function takeOrder(a: Orderable, b: Orderable): number {
  if (a.expiresAt !== b.expiresAt) {
    if (a.expiresAt === null) return 1;
    if (b.expiresAt === null) return -1;
    return a.expiresAt - b.expiresAt;
  }
  return a.seq - b.seq;
}

/** KBOX-68, KBOX-71: only a `held` spare is usable, and one expiring inside the key's grace plus 2 days never is. */
export const usable = (spare: { readonly status: string; readonly expiresAt: number | null }, now: number, graceMs: number): boolean =>
  spare.status === 'held' && (spare.expiresAt === null || spare.expiresAt > now + graceMs + SPARE_MARGIN_MS);

/** KBOX-72: a spare whose state is `unknown` is tried again by the settle job only once its row has stood this long (a status call that went out and was not answered). */
export const SETTLE_RETRY_MS = 60 * 60 * 1000;

/**
 * KBOX-72 (P2, P4): a spare the settle job may make inactive, as far as its own row says: `held`, bound (it has a platform key id, which a spare gets
 * only after the two-way check of KBOX-69 step 6 or the rebind), and its recorded state `active`, or `unknown` for at least `SETTLE_RETRY_MS`.
 */
export const settleable = (
  spare: { readonly status: string; readonly platformKeyId: string | null; readonly platformState: PlatformState; readonly changedAt: number },
  now: number,
): boolean =>
  spare.status === 'held' &&
  spare.platformKeyId !== null &&
  (spare.platformState === 'active' || (spare.platformState === 'unknown' && now - spare.changedAt >= SETTLE_RETRY_MS));

/** KBOX-73: a bound spare's key as the platform lists it, and what the box records of the spare: the parts the daily check compares. */
export interface ListedState {
  readonly status: 'active' | 'inactive' | 'archived' | 'expired';
  readonly expiresAt: number | null;
}

/**
 * What the daily check does with one bound spare, from its listing (KBOX-73, in the spec's order): `expiresAt` the listed expiry when it differs;
 * `dies` the dead code (listed `expired` or `archived`, absent from a complete listing, or listed `inactive` while recorded `active` and P1 does not
 * hold); `state` the state to record (a recorded `unknown` takes the listed one, then the rules read what is recorded; listed `inactive` while
 * recorded `active` under P1; listed `active` while recorded `inactive`); `switchedOn` the last of those, which the box undoes through the settle job.
 */
export interface BoundPlan {
  readonly expiresAt?: number | null;
  readonly dies?: DeadCode;
  readonly state?: PlatformState;
  readonly switchedOn: boolean;
}

export function planBound(spare: { readonly platformState: PlatformState; readonly expiresAt: number | null }, listed: ListedState | undefined, holdsInactive: boolean): BoundPlan {
  if (listed === undefined) return { dies: 'absent', switchedOn: false };
  const expiry = listed.expiresAt === spare.expiresAt ? {} : { expiresAt: listed.expiresAt };
  if (listed.status === 'expired' || listed.status === 'archived') return { ...expiry, dies: listed.status, switchedOn: false };
  if (spare.platformState === 'unknown') return { ...expiry, state: listed.status, switchedOn: false };
  if (listed.status === 'active' && spare.platformState === 'inactive') return { ...expiry, state: 'active', switchedOn: true };
  if (listed.status === 'inactive' && spare.platformState === 'active') return holdsInactive ? { ...expiry, state: 'inactive', switchedOn: false } : { ...expiry, dies: 'inactive_outside', switchedOn: false };
  return { ...expiry, switchedOn: false };
}

/** KBOX-73: below this many spares that will still be usable at the key's next due date, the box asks the owner for more. */
export const LOW_WATER = 2;
/** KBOX-73: the box asks at most once per key in this long (measured from its latest own ask). */
export const LOW_WATER_GAP_MS = 30 * 24 * 60 * 60 * 1000;

/**
 * KBOX-73 (low water): whether the spare will still be usable when its turn comes at `at`: in the pool and waiting (`held`, or `settling`, which the
 * settle job returns to `held`), and not expiring inside the key's grace plus the margin counted from `at`. The usable test, asked at a later time.
 */
export const usableAt = (spare: { readonly status: string; readonly expiresAt: number | null }, at: number, graceMs: number): boolean =>
  (spare.status === 'held' || spare.status === 'settling') && usable({ status: 'held', expiresAt: spare.expiresAt }, at, graceMs);
