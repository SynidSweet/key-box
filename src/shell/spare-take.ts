// KBOX-71: step 3 of a run of origin `spare`, behind the `SpareTaker` port. A rotation of an admin key on a paste-source platform takes the key's
// next usable spare instead of asking for a paste: (a) resume, (b) the candidate (the one this run claimed, or the first usable one, claimed),
// (c) switching a bound spare on at its platform, (d) the duplicate guard, (e) the verifier, (f) the store. A spare dies in (c), (d) or (e) and
// the next one is tried, at most `SPARE_DEATHS_PER_RUN` per run. Every write on the claimed spare is a compare-and-set on `claimed` by this run
// (KBOX-68); one that changes no row fails the run `spare_moved`. Origin `spare` never asks the platform to make a key, so it has no orphan.
// Also here: the return of the spare when the run fails before any push (KBOX-17 as amended), and the two parts of the tick's sweep this rule
// builds (the release of claimed spares of ended runs, and the cleanup of taken spares once their generation is settled).
import { timingSafeEqual } from 'node:crypto';
import type { Audit } from '../ports/audit.ts';
import type { Clock, Scheduler } from '../ports/clock.ts';
import type { EventLog } from '../ports/events.ts';
import type { Lent } from '../ports/types.ts';
import type { Vault } from '../ports/vault.ts';
import { ApiError, VaultError } from '../pure/errors.ts';
import { SPARE_NOTICES } from '../pure/schemas.ts';
import { ACTIVATION_SETTLE_MS, ACTIVATION_SETTLE_TRIES, SPARE_DEATHS_PER_RUN, TAKE_DEATHS, spareRef, usable } from '../pure/spares.ts';
import type { DeadCode } from '../pure/spares.ts';
import { kindOfStored, kitFor, tryLend, verifierFor, verifyTargetOf } from './rotation-ports.ts';
import type { PlatformKit, PlatformSource, Point, SparePool } from './rotation-ports.ts';
import type { KeyHead, KeyInfo, RotationStore, RunRow } from './rotation-store.ts';
import type { Spare, SpareStore } from './spare-store.ts';

const HOUR_MS = 3600_000;

/** What step 3 came to: the new generation is stored and the run goes on, or the run fails at `issuing` with the code. */
export type TakeResult = { readonly then: 'advance' } | { readonly then: 'fail'; readonly code: string };

/** The orchestrator's own seam, handed over as it is to the deletion step: where a test stops the process. */
export interface TakeIo {
  readonly point: (p: Point) => Promise<void>;
}

export interface SpareTaker {
  /** The pool `rotationSourceOf` reads. */
  readonly pool: SparePool;
  /** KBOX-71 step 3 for a run of origin `spare`. A throw (the master unreadable inside `SpareControl`) is the step's own failure, never an outcome. */
  take(run: RunRow, io: TakeIo): Promise<TakeResult>;
  /**
   * KBOX-71: a run of origin `spare` that rolls back with no receipt row (nothing was pushed). With nothing stored (it failed at `issuing`), its
   * claimed spare goes back to `held` and a file left at gen_new is deleted. Else gen_new becomes `failed` and its spare `held` in one
   * transaction (`failSpareGen`; already `failed`: straight on), and the file at gen_new is deleted. `not_taken` when gen_new is stored and no
   * spare was taken with it: the caller then rolls back as today, leaving the generation `grace`.
   */
  giveBack(run: RunRow, io: TakeIo): Promise<'returned' | 'not_taken'>;
}

/** The tick's half of the module: the parts of the sweep that KBOX-71 builds (`KBOX-73` adds its own). The orchestrator never sees them. */
export interface SpareSweep {
  /** The tick's sweep: a spare still `claimed` by a run that ended goes back to `held`, or becomes `taken` when the run's gen_new has a row. */
  releaseEnded(): void;
  /**
   * The tick's sweep: the file of a `taken` spare is deleted once its generation is `current`, `grace`, `retired` or `failed`, or has no row, with
   * one `key.changed`; at the promote of that generation the key's `expires_at` takes the spare's first (only when it changes).
   */
  cleanTaken(): void;
}

export interface SpareTakerDeps extends Pick<PlatformSource, 'platform' | 'master'> {
  readonly store: RotationStore;
  readonly spares: SpareStore;
  readonly vault: Vault;
  readonly clock: Clock;
  readonly scheduler: Scheduler;
  readonly audit: Audit;
  readonly events: EventLog;
}

const ADVANCE: TakeResult = { then: 'advance' };
const failed = (code: string): TakeResult => ({ then: 'fail', code });
const MOVED = failed('spare_moved');
const ENDED: ReadonlySet<RunRow['state']> = new Set(['done', 'failed', 'abandoned']);
/** The generation statuses after which a taken spare's file is no longer needed: its value lives as that generation, or never will. */
const SETTLED: ReadonlySet<string> = new Set(['current', 'grace', 'retired', 'failed']);

const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && timingSafeEqual(a, b);

/** What (c) came to: switched on, dead (the next one is tried), or the run's failure. */
type Activation = { readonly then: 'on' } | { readonly then: 'dead' } | TakeResult;

export function createSpareTaker(deps: SpareTakerDeps): SpareTaker & SpareSweep {
  const { store, spares, vault } = deps;
  const now = (): number => deps.clock.now();
  const sleep = (ms: number): Promise<void> =>
    new Promise((resolve) => {
      deps.scheduler.after(ms, resolve);
    });

  const claimedBy = (run: RunRow): Spare | undefined => spares.list(run.keyref).find((s) => s.status === 'claimed' && s.runId === run.runId);
  const deathsOf = (run: RunRow, codes: readonly DeadCode[]): number =>
    spares.list(run.keyref).filter((s) => s.status === 'dead' && s.runId === run.runId && s.deadCode !== null && codes.includes(s.deadCode)).length;
  const mine = (run: RunRow) => ({ status: 'claimed', runId: run.runId }) as const;

  /** The claimed spare dies with the code (audited); false when it was no longer claimed by the run. */
  function kill(run: RunRow, spare: Spare, code: DeadCode): boolean {
    if (!spares.transition(run.keyref, spare.seq, mine(run), { status: 'dead', code })) return false;
    deps.audit.append({ action: 'spare.dead', subject: run.keyref, at: now(), detail: { seq: spare.seq, code } });
    return true;
  }

  /** The run's spare as it ends: back to `held`, or `taken` with gen_new when that generation has a row (never a generation's value in the pool). */
  function release(run: RunRow, spare: Spare): boolean {
    const stored = store.gen(run.keyref, run.genNew) !== undefined;
    return spares.transition(run.keyref, spare.seq, mine(run), stored ? { status: 'taken', takenGen: run.genNew } : { status: 'held' });
  }

  /** The spare's own file, lent: undefined only when the vault answers that it is absent (`unknown_key`). Any other throw is the step's own failure. */
  function lendSpare(run: RunRow, spare: Spare): Lent | undefined {
    try {
      return vault.lend(spareRef(run.keyref), spare.seq);
    } catch (error) {
      if (error instanceof VaultError && error.failure === 'unknown_key') return undefined;
      throw error;
    }
  }

  /** (b): the spare this run claimed, or the first usable one claimed now; none, or the run's deaths spent, fails the run. */
  async function candidate(run: RunRow, head: KeyHead, io: TakeIo): Promise<Spare | TakeResult> {
    const held = claimedBy(run);
    if (held !== undefined) return held;
    const graceMs = head.graceHours * HOUR_MS;
    if (deathsOf(run, TAKE_DEATHS) >= SPARE_DEATHS_PER_RUN) {
      return failed(spares.list(run.keyref).some((s) => usable(s, now(), graceMs)) ? 'spares_failing' : 'pool_exhausted');
    }
    const claimed = spares.claim(run.keyref, run.runId, graceMs);
    if (claimed === undefined) return failed('pool_exhausted');
    await io.point('spare_claimed');
    return claimed;
  }

  /** (c): a bound spare not known to be on is switched on with the key's master, `unknown` written first. */
  async function activate(run: RunRow, head: KeyHead, info: KeyInfo, kit: PlatformKit, spare: Spare, id: string, io: TakeIo): Promise<Activation> {
    const control = kit.spares;
    // A bound spare on an entry that no longer declares spare control cannot be switched on: the run fails and the spare stays held.
    if (control === undefined) return failed('spare_unreachable');
    const master = deps.master(head.platform, info.location, info.scopeItems);
    if (!master.ok) return failed(master.code);
    if (!spares.setPlatformState(run.keyref, spare.seq, mine(run), 'unknown')) return MOVED;
    await io.point('spare_activating');
    const outcome = await control.setStatus(id, 'active', master.value);
    deps.audit.append({ action: 'spare.state_set', subject: run.keyref, at: now(), detail: { seq: spare.seq, to: 'active', outcome, outside: false } });
    await io.point('spare_activated');
    switch (outcome) {
      case 'done':
        return spares.setPlatformState(run.keyref, spare.seq, mine(run), 'active') ? { then: 'on' } : MOVED;
      case 'absent':
      case 'refused':
        return kill(run, spare, outcome) ? { then: 'dead' } : MOVED;
      case 'master_refused':
        // No spare is killed for a fault of the master.
        return failed('master_refused');
      case 'unreachable':
        return failed('spare_unreachable');
    }
  }

  /** (d): whether the value is the key's current or a grace generation's; `unreadable` when one of those cannot be read (fail closed). */
  async function duplicate(head: KeyHead, value: Lent): Promise<'same' | 'unique' | 'unreadable'> {
    const live = store.gens(head.keyref).filter((g) => g.status === 'current' || g.status === 'grace');
    return value.use(async (bytes) => {
      for (const gen of live) {
        const other = tryLend(vault, head.keyref, gen.gen);
        if (!other.ok) return 'unreadable';
        if (await other.value.use((stored) => Promise.resolve(sameBytes(bytes, stored)))) return 'same';
      }
      return 'unique';
    });
  }

  /** (e): the verifier that applies to the key, asked again up to ACTIVATION_SETTLE_TRIES times on a spare switched on in this step. */
  async function verify(head: KeyHead, info: KeyInfo, kit: PlatformKit, value: Lent, activated: boolean): Promise<'ok' | 'rejected' | 'unreachable' | TakeResult> {
    const verifier = verifierFor(kit, kindOfStored(info));
    // KBOX-58: no verifier applies to the key, so the step passes, as step 5 does.
    if (verifier === undefined) return 'ok';
    const chosen = verifier.needsMaster === true ? deps.master(head.platform, info.location, info.scopeItems) : undefined;
    if (chosen !== undefined && !chosen.ok) return failed(chosen.code);
    const target = verifyTargetOf(verifier, { platform: head.platform, at: info.location, ...(info.verifyHint === undefined ? {} : { hint: info.verifyHint }) }, chosen?.ok === true ? chosen.value : undefined);
    const ask = async (): Promise<'ok' | 'rejected' | 'unreachable'> => {
      try {
        return await verifier.verify(value, target);
      } catch {
        // As at step 5: a verifier that throws has not answered.
        return 'unreachable';
      }
    };
    let verdict = await ask();
    for (let tries = 0; verdict === 'rejected' && activated && tries < ACTIVATION_SETTLE_TRIES; tries += 1) {
      await sleep(ACTIVATION_SETTLE_MS);
      verdict = await ask();
    }
    return verdict;
  }

  /** (f): the value at gen_new, then the generation and the take in one transaction (`putSpareGen`), then `spare.taken`. */
  async function stash(run: RunRow, info: KeyInfo, spare: Spare, value: Lent, io: TakeIo): Promise<TakeResult> {
    try {
      await value.use((bytes) => {
        vault.put(run.keyref, run.genNew, bytes);
        return Promise.resolve();
      });
    } catch {
      return failed('store_failed');
    }
    await io.point('spare_put');
    try {
      // The id stays null: a generation with a platform key id is read as box-made, and its ender as `issuer` (`enderOf`).
      store.putSpareGen({ keyref: run.keyref, gen: run.genNew, status: 'pending', platformKeyId: null, location: info.location }, { seq: spare.seq, runId: run.runId });
    } catch (error) {
      if (error instanceof ApiError && error.detail !== undefined && 'code' in error.detail && error.detail.code === 'spare_moved') return MOVED;
      throw error;
    }
    deps.audit.append({ action: 'spare.taken', subject: run.keyref, at: now(), detail: { seq: spare.seq, gen: run.genNew, run_id: run.runId } });
    await io.point('stored');
    return ADVANCE;
  }

  return {
    pool: spares,

    async take(run, io) {
      const head = store.key(run.keyref);
      const info = store.keyInfo(run.keyref);
      const kit = head === undefined ? undefined : kitFor(deps, head);
      if (head === undefined || info === undefined || kit === undefined) return failed('no_adapter');
      // (a) Stored: a spare still claimed by this run becomes taken (a guard: the take's one transaction makes that state unreachable). A write
      // that changes no row fails the run: this guard is the one defence of "never a generation's value back in the pool".
      if (store.gen(run.keyref, run.genNew) !== undefined) {
        const held = claimedBy(run);
        if (held !== undefined && !release(run, held)) return MOVED;
        return ADVANCE;
      }
      for (;;) {
        const spare = await candidate(run, head, io);
        if (!('seq' in spare)) return spare;
        let activated = false;
        if (spare.platformKeyId !== null && spare.platformState !== 'active') {
          const on = await activate(run, head, info, kit, spare, spare.platformKeyId, io);
          if (on.then === 'dead') continue;
          if (on.then !== 'on') return on;
          activated = true;
        }
        const value = lendSpare(run, spare);
        // A spare whose file is gone cannot be taken: it is dead `lost`, as the sweep would mark it, and is not one of the run's deaths. The
        // sweep never sees a row that is already dead, so the run's first lost spare sends the one `spare_lost` notice.
        if (value === undefined) {
          const first = deathsOf(run, ['lost']) === 0;
          if (!kill(run, spare, 'lost')) return MOVED;
          if (first) deps.events.append('box.notice', { code: 'spare_lost', text: SPARE_NOTICES.spare_lost });
          continue;
        }
        const same = await duplicate(head, value);
        if (same === 'unreadable') return failed('cannot_compare');
        if (same === 'same') {
          if (!kill(run, spare, 'duplicate')) return MOVED;
          continue;
        }
        const verdict = await verify(head, info, kit, value, activated);
        if (typeof verdict === 'object') return verdict;
        if (verdict === 'unreachable') return failed('verifier_unreachable');
        if (verdict === 'rejected') {
          const first = deathsOf(run, ['verifier_rejected']) === 0;
          if (!kill(run, spare, 'verifier_rejected')) return MOVED;
          if (first) deps.events.append('box.notice', { code: 'spare_dead', text: SPARE_NOTICES.spare_dead });
          continue;
        }
        return stash(run, info, spare, value, io);
      }
    },

    async giveBack(run, io) {
      const gen = store.gen(run.keyref, run.genNew);
      const held = claimedBy(run);
      if (gen === undefined) {
        if (held !== undefined) release(run, held);
        // A crash between the value's put and the store transaction leaves a file with no row; the value is still in the spare's own file.
        vault.retire(run.keyref, run.genNew);
        return 'returned';
      }
      if (held !== undefined) release(run, held);
      if (gen.status !== 'failed') {
        const taken = spares.list(run.keyref).find((s) => s.status === 'taken' && s.takenGen === run.genNew && s.runId === run.runId);
        if (taken === undefined) return 'not_taken';
        store.failSpareGen(run.keyref, run.genNew, taken.seq);
        await io.point('spare_returned');
      }
      vault.retire(run.keyref, run.genNew);
      return 'returned';
    },

    releaseEnded() {
      for (const spare of spares.inStatus('claimed')) {
        const run = spare.runId === null ? undefined : store.run(spare.runId);
        if (run === undefined || !ENDED.has(run.state)) continue;
        release(run, spare);
      }
    },

    cleanTaken() {
      for (const spare of spares.inStatus('taken')) {
        if (spare.takenGen === null || !vault.generations(spareRef(spare.keyref)).includes(spare.seq)) continue;
        const gen = store.gen(spare.keyref, spare.takenGen);
        if (gen !== undefined && !SETTLED.has(gen.status)) continue;
        // At the promote of the generation: the key's expiry is the spare's (null when unbound), written before the file goes, so a crash repeats it.
        // A changed expiry already wrote the key's `key.changed` (`setExpiry`); the sweep writes exactly one for the key, after no await.
        const expiryWrote = gen?.status === 'current' && store.key(spare.keyref)?.genCurrent === gen.gen && store.setExpiry(spare.keyref, spare.expiresAt);
        vault.retire(spareRef(spare.keyref), spare.seq);
        if (!expiryWrote) deps.events.append('key.changed', { keyref: spare.keyref });
      }
    },
  };
}
