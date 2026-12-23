// KBOX-72: the settle job. It keeps Anthropic spares inactive at the platform while they wait in the pool, checks that the switch took, and undoes it
// at once when the box switched the wrong key. It is one background job, never part of a request and never in front of another job: the tick (which
// stays synchronous) and a submit that held a value only ask for it through `start`, and one already running is joined, not doubled. Its waits go
// through the scheduler port. For each spare that meets P1 to P4 it runs the steps of KBOX-72 as the spare-inactive review ruled them: (0) the
// verifier asked once, only `ok` going on, (1) `held` to `settling` and `unknown`, (2) the status call, (3) after `done` or `unreachable`, the verifier
// asked up to `ACTIVATION_SETTLE_TRIES` times, `ACTIVATION_SETTLE_MS` apart, until it says `rejected`, (4) after `done` and `ok`, the undo, the
// reactivation asked up to `ACTIVATION_SETTLE_TRIES` times; after `unreachable`, or a verifier that never answers, one reactivation with the binding
// kept. Once step 2 has answered, nothing that throws skips what follows: the spare's steps run to their end and the failure is let out after. Every
// write on the row is a compare-and-set (KBOX-68); the platform calls of steps 3 and 4 run whatever the row's status is by then, because they check
// and undo a change the box made at the platform. No value is ever written to an audit row or an event.
import type { Audit, AuditEvent } from '../ports/audit.ts';
import type { Clock, Scheduler } from '../ports/clock.ts';
import type { EventLog } from '../ports/events.ts';
import type { SpareControl, SpareStatusOutcome, Verifier } from '../ports/issuer.ts';
import type { Lent } from '../ports/types.ts';
import type { Vault } from '../ports/vault.ts';
import { VaultError } from '../pure/errors.ts';
import { SPARE_NOTICES } from '../pure/schemas.ts';
import { ACTIVATION_SETTLE_MS, ACTIVATION_SETTLE_TRIES, settleable, spareRef } from '../pure/spares.ts';
import type { PlatformState } from '../pure/spares.ts';
import { kindOfStored, kitFor, verifierFor, verifyTargetOf } from './rotation-ports.ts';
import type { PlatformSource } from './rotation-ports.ts';
import type { KeyHead, KeyInfo, RotationStore } from './rotation-store.ts';
import type { Spare, SpareStore } from './spare-store.ts';

/** What the callers that only ask for the job see: the tick's sweep and a submit that held a value. */
export interface SettleStarter {
  /**
   * Asks for a settle job and returns at once; a job already asked for or running is joined. Never throws and never waits for the platform: a store
   * that fails while it looks for a target is audited `settle_failed`, and no job is asked for. `outside` names spares the platform lists as
   * switched on that the box recorded inactive (KBOX-73's daily check): the job's `inactive` call for each is audited `outside: true`. The marks
   * last until the job that was asked for ends.
   */
  start(outside?: readonly SpareRef[]): void;
}

/** A spare by its key and number. */
export interface SpareRef {
  readonly keyref: string;
  readonly seq: number;
}

export interface SpareSettle extends SettleStarter {
  /**
   * From now on `start` does nothing and a job asked for but not begun does not begin; a running job finishes the spare it works on (its steps, the
   * undo included) and starts no other.
   */
  stop(): void;
  /** Resolves once no job is asked for or running (a job waiting on the scheduler is running). */
  idle(): Promise<void>;
}

export interface SpareSettleDeps extends Pick<PlatformSource, 'platform' | 'master'> {
  readonly store: Pick<RotationStore, 'key' | 'keyInfo'>;
  readonly spares: Pick<SpareStore, 'inStatus' | 'transition' | 'setPlatformState' | 'unbind'>;
  readonly vault: Pick<Vault, 'lend'>;
  readonly clock: Clock;
  readonly scheduler: Scheduler;
  readonly audit: Audit;
  readonly events: EventLog;
}

/** A spare that meets P1 to P4 now, with everything its steps ask. */
interface Target {
  readonly spare: Spare;
  /** The spare's platform key id: set, or the spare would not meet P4. */
  readonly id: string;
  readonly head: KeyHead;
  readonly info: KeyInfo;
  readonly control: SpareControl;
  readonly verifier: Verifier;
  readonly master: Lent;
}

type Verdict = 'ok' | 'rejected' | 'unreachable';

const SETTLING = { status: 'settling' } as const;

/** What a piece of work threw, as a result the caller must look at; undefined when it did not throw. */
type Thrown = { readonly error: unknown } | undefined;

function thrownBy(work: () => void): Thrown {
  try {
    work();
    return undefined;
  } catch (error) {
    return { error };
  }
}

async function answerOf<T>(work: () => Promise<T>): Promise<{ readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: unknown }> {
  try {
    return { ok: true, value: await work() };
  } catch (error) {
    return { ok: false, error };
  }
}

/**
 * The failures a spare's steps went past once the box had changed something at the platform: an audit row, a row write, a notice or a status call
 * that threw. None is dropped: the steps go on to their end, the undo included, and `rethrow` lets them out after.
 */
class Carried {
  readonly #errors: unknown[] = [];

  /** Runs one write; its throw is kept and the steps go on. */
  write(work: () => void): void {
    const thrown = thrownBy(work);
    if (thrown !== undefined) this.#errors.push(thrown.error);
  }

  keep(error: unknown): void {
    this.#errors.push(error);
  }

  /** Throws what was kept, if anything: the one failure, or all of them together. */
  rethrow(): void {
    if (this.#errors.length === 1) throw this.#errors[0];
    if (this.#errors.length > 1) throw new AggregateError(this.#errors, 'the settle steps went past more than one failure');
  }
}

export function createSpareSettle(deps: SpareSettleDeps): SpareSettle {
  const { spares } = deps;
  const now = (): number => deps.clock.now();
  const refKey = (ref: SpareRef): string => `${ref.keyref}\n${ref.seq}`;
  /** The spares the daily check found switched on outside the box (KBOX-73), by `refKey`, until the job that was asked for ends. */
  const outsideCases = new Set<string>();
  const sleep = (ms: number): Promise<void> =>
    new Promise((resolve) => {
      deps.scheduler.after(ms, resolve);
    });
  /** The audit row of a step failure of the job, with a fixed code (the error's text may hold a key). */
  const settleFailed = (subject: string): AuditEvent => ({ action: 'rotation.drive_failed', subject, at: now(), detail: { run_id: 'settle', code: 'settle_failed' } });

  /** The spare as the job may work on it now: P1 (the entry declares spares and its probes are proven), P2, P3 (a unique master) and P4 (bound), and a verifier for steps 0 and 3. */
  function targetOf(spare: Spare): Target | undefined {
    const id = spare.platformKeyId;
    if (id === null || !settleable(spare, now())) return undefined;
    const head = deps.store.key(spare.keyref);
    const info = deps.store.keyInfo(spare.keyref);
    if (head === undefined || info === undefined) return undefined;
    const kit = kitFor(deps, head);
    const control = kit?.spares;
    if (kit?.holdsInactive !== true || control === undefined) return undefined;
    // Step 3 cannot check the switch without a verifier that applies to the key, so no switch is made.
    const verifier = verifierFor(kit, kindOfStored(info));
    const master = deps.master(head.platform, info.location, info.scopeItems);
    if (verifier === undefined || !master.ok) return undefined;
    return { spare, id, head, info, control, verifier, master: master.value };
  }

  /** The spare's own file, lent for steps 0 and 3; undefined when the vault says it is absent (the sweep of KBOX-73 marks such a row lost). */
  function lendSpare(spare: Spare): Lent | undefined {
    try {
      return deps.vault.lend(spareRef(spare.keyref), spare.seq);
    } catch (error) {
      if (error instanceof VaultError && error.failure === 'unknown_key') return undefined;
      throw error;
    }
  }

  /** One verifier ask with the spare's value. As at KBOX-71 (e), a verifier that throws has not answered. */
  async function ask(t: Target, value: Lent): Promise<Verdict> {
    try {
      const target = verifyTargetOf(t.verifier, { platform: t.head.platform, at: t.info.location, ...(t.info.verifyHint === undefined ? {} : { hint: t.info.verifyHint }) }, t.master);
      return await t.verifier.verify(value, target);
    } catch {
      return 'unreachable';
    }
  }

  /** One status call, audited as it is answered (`spare.state_set`, never a value); an audit write that throws is carried, never in the way of what follows. */
  async function setStatus(t: Target, to: 'active' | 'inactive', carried: Carried): Promise<SpareStatusOutcome> {
    const outcome = await t.control.setStatus(t.id, to, t.master);
    const outside = to === 'inactive' && outsideCases.has(refKey(t.spare));
    carried.write(() => deps.audit.append({ action: 'spare.state_set', subject: t.spare.keyref, at: now(), detail: { seq: t.spare.seq, to, outcome, outside } }));
    return outcome;
  }

  /** One reactivation ask; a call that throws has not answered, and its failure is carried. */
  async function activation(t: Target, carried: Carried): Promise<SpareStatusOutcome | undefined> {
    const answer = await answerOf(() => setStatus(t, 'active', carried));
    if (answer.ok) return answer.value;
    carried.keep(answer.error);
    return undefined;
  }

  /** The spare leaves `settling` for `held` with the state the box now knows; both writes are compare-and-sets on `settling`, so a row that moved is left alone. */
  function returnHeld(t: Target, state: PlatformState | undefined): void {
    const { keyref, seq } = t.spare;
    if (state !== undefined && !spares.setPlatformState(keyref, seq, SETTLING, state)) return;
    spares.transition(keyref, seq, SETTLING, { status: 'held' });
  }

  /** Step 0: one ask before the switch, so that step 3's `rejected` proves the switch took. Only `ok` goes on; `rejected` kills the spare (compare-and-set on `held`). */
  async function worksNow(t: Target, value: Lent): Promise<boolean> {
    const verdict = await ask(t, value);
    if (verdict === 'rejected') {
      const { keyref, seq } = t.spare;
      if (spares.transition(keyref, seq, { status: 'held' }, { status: 'dead', code: 'verifier_rejected' })) deps.audit.append({ action: 'spare.dead', subject: keyref, at: now(), detail: { seq, code: 'verifier_rejected' } });
    }
    return verdict === 'ok';
  }

  /** Step 3: up to `ACTIVATION_SETTLE_TRIES` asks, `ACTIVATION_SETTLE_MS` before each, until the verifier says `rejected`; the last verdict. Never throws. */
  async function checked(t: Target, value: Lent): Promise<Verdict> {
    let verdict: Verdict = 'unreachable';
    for (let tries = 0; tries < ACTIVATION_SETTLE_TRIES && verdict !== 'rejected'; tries += 1) {
      await sleep(ACTIVATION_SETTLE_MS);
      verdict = await ask(t, value);
    }
    return verdict;
  }

  /**
   * Step 4: the verifier still accepts after a `done`, so the id set inactive belongs to a key that may be in use. It is set active up to
   * `ACTIVATION_SETTLE_TRIES` times, `ACTIVATION_SETTLE_MS` apart, until the platform answers `done` or `absent`. Whatever the answers, the binding is
   * cleared (by its id, whatever the row's status) and the spare returns to held; the state is `active` only on `done`. With no such answer the owner
   * is told by the id the box switched off (`spare.undo_failed`, `spare_undo_failed`), otherwise `spare_bind_undone`.
   */
  async function undo(t: Target, carried: Carried): Promise<void> {
    let answered: SpareStatusOutcome | undefined;
    for (let tries = 0; tries < ACTIVATION_SETTLE_TRIES; tries += 1) {
      if (tries > 0) await sleep(ACTIVATION_SETTLE_MS);
      answered = await activation(t, carried);
      if (answered === 'done' || answered === 'absent') break;
    }
    const { keyref, seq } = t.spare;
    carried.write(() => {
      if (spares.unbind(keyref, seq, t.id)) deps.audit.append({ action: 'spare.unbound', subject: keyref, at: now(), detail: { seq } });
    });
    carried.write(() => returnHeld(t, answered === 'done' ? 'active' : 'unknown'));
    if (answered === 'done' || answered === 'absent') {
      carried.write(() => deps.events.append('box.notice', { code: 'spare_bind_undone', text: SPARE_NOTICES.spare_bind_undone }));
      return;
    }
    carried.write(() => deps.audit.append({ action: 'spare.undo_failed', subject: keyref, at: now(), detail: { seq, platform_key_id: t.id } }));
    carried.write(() => deps.events.append('box.notice', { code: 'spare_undo_failed', text: SPARE_NOTICES.spare_undo_failed }));
  }

  /** The switch is not confirmed (step 2 `unreachable` not followed by `rejected`, or a verifier that never answered): it is undone once, but the binding was not proven wrong and stays. */
  async function reactivate(t: Target, carried: Carried): Promise<void> {
    const answered = await activation(t, carried);
    carried.write(() => returnHeld(t, answered === 'done' ? 'active' : 'unknown'));
  }

  /** Steps 2 to 4 for one spare that step 1 has moved to `settling`. Every path from a `done` or `unreachable` reaches `rejected` or a reactivation ask. */
  async function switchOff(t: Target, value: Lent, carried: Carried): Promise<void> {
    const { keyref, seq } = t.spare;
    const outcome = await setStatus(t, 'inactive', carried);
    switch (outcome) {
      case 'done':
      case 'unreachable': {
        // An `unreachable` may have landed (a timeout after the request reached the platform), so it is checked as a `done` is.
        const verdict = await checked(t, value);
        if (verdict === 'rejected') {
          carried.write(() => {
            if (spares.setPlatformState(keyref, seq, SETTLING, 'inactive')) spares.transition(keyref, seq, SETTLING, { status: 'held' });
          });
        } else if (verdict === 'ok' && outcome === 'done') {
          await undo(t, carried);
        } else {
          await reactivate(t, carried);
        }
        return;
      }
      case 'absent':
        if (spares.transition(keyref, seq, SETTLING, { status: 'dead', code: 'absent' })) deps.audit.append({ action: 'spare.dead', subject: keyref, at: now(), detail: { seq, code: 'absent' } });
        return;
      case 'refused':
        returnHeld(t, 'active');
        return;
      case 'master_refused':
        // Nothing was switched; step 1 wrote `unknown`: P2 lets a later job try again after SETTLE_RETRY_MS.
        returnHeld(t, undefined);
        return;
    }
  }

  /** One spare, from step 0; a step that throws (the box's own master store failing, KBOX-72) is audited and returns the spare to `held`. */
  async function settleOne(t: Target): Promise<void> {
    const { keyref, seq } = t.spare;
    try {
      const value = lendSpare(t.spare);
      if (value === undefined) return;
      if (!(await worksNow(t, value))) return;
      if (!spares.transition(keyref, seq, { status: 'held' }, { status: 'settling' })) return;
      if (!spares.setPlatformState(keyref, seq, SETTLING, 'unknown')) return;
      const carried = new Carried();
      await switchOff(t, value, carried);
      carried.rethrow();
    } catch {
      // The spare is not left settling; a spare that already left it is not touched.
      spares.transition(keyref, seq, SETTLING, { status: 'held' });
      deps.audit.append(settleFailed(keyref));
    }
  }

  /** The next held spare that meets P1 to P4 now and this job has not tried. */
  function next(tried: ReadonlySet<string>): Target | undefined {
    for (const spare of spares.inStatus('held')) {
      if (tried.has(refKey(spare))) continue;
      const target = targetOf(spare);
      if (target !== undefined) return target;
    }
    return undefined;
  }

  let stopped = false;
  let running: Promise<void> | undefined;

  /** Spare after spare until none is left or the job is stopped; a stop lets the current spare finish. */
  async function job(): Promise<void> {
    const tried = new Set<string>();
    while (!stopped) {
      const t = next(tried);
      if (t === undefined) return;
      tried.add(refKey(t.spare));
      await settleOne(t);
    }
  }

  /** Whether a spare qualifies now; a store that fails while it looks is audited and counts as none (`start` never throws). */
  function wanted(): boolean {
    try {
      return next(new Set()) !== undefined;
    } catch {
      deps.audit.append(settleFailed('settle'));
      return false;
    }
  }

  return {
    start(outside = []) {
      if (stopped) return;
      for (const ref of outside) outsideCases.add(refKey(ref));
      if (running !== undefined) return;
      // Nothing to settle now (the usual tick, and every platform without inactive storage): no job is asked for.
      if (!wanted()) {
        outsideCases.clear();
        return;
      }
      // The job begins in a timer of zero, never inside the caller: a request or a tick makes no status call itself.
      running = new Promise<void>((done) => {
        deps.scheduler.after(0, () => {
          const finished = (): void => {
            running = undefined;
            outsideCases.clear();
            done();
          };
          if (stopped) return finished();
          void job()
            .catch(() => deps.audit.append(settleFailed('settle')))
            .finally(finished);
        });
      });
    },
    stop() {
      stopped = true;
    },
    async idle() {
      while (running !== undefined) await running;
    },
  };
}
