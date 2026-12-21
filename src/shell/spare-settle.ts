// KBOX-72: the settle job. It keeps Anthropic spares inactive at the platform while they wait in the pool, checks that the switch took, and undoes it
// at once when the box switched the wrong key. It is one background job, never part of a request and never in front of another job: the tick (which
// stays synchronous) and a submit that held a value only ask for it through `start`, and one already running is joined, not doubled. Its waits go
// through the scheduler port. For each spare that meets P1 to P4 it runs the four steps of KBOX-72: (1) `held` to `settling` and `unknown`, (2) the
// status call, (3) the verifier asked up to `ACTIVATION_SETTLE_TRIES` times, `ACTIVATION_SETTLE_MS` apart, until it says `rejected`, (4) the undo
// when it still says `ok`. Every write on the row is a compare-and-set (KBOX-68); the platform calls of steps 3 and 4 run whatever the row's
// status is by then, because they check and undo a change the box made at the platform. No value is ever written to an audit row or an event.
import type { Audit } from '../ports/audit.ts';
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
  /** Asks for a settle job and returns at once; a job already asked for or running is joined. Never throws and never waits for the platform. */
  start(): void;
}

export interface SpareSettle extends SettleStarter {
  /** From now on `start` does nothing and a job asked for but not begun does not begin; the spare a running job works on is finished. */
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

export function createSpareSettle(deps: SpareSettleDeps): SpareSettle {
  const { spares } = deps;
  const now = (): number => deps.clock.now();
  const sleep = (ms: number): Promise<void> =>
    new Promise((resolve) => {
      deps.scheduler.after(ms, resolve);
    });

  /** The spare as the job may work on it now: P1 (the entry declares spares and its probes are proven), P2, P3 (a unique master) and P4 (bound), and a verifier for step 3. */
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

  /** The spare's own file, lent for step 3; undefined when the vault says it is absent (the sweep of KBOX-73 marks such a row lost). */
  function lendSpare(spare: Spare): Lent | undefined {
    try {
      return deps.vault.lend(spareRef(spare.keyref), spare.seq);
    } catch (error) {
      if (error instanceof VaultError && error.failure === 'unknown_key') return undefined;
      throw error;
    }
  }

  /** One status call, audited as it is answered (`spare.state_set`, never a value). */
  async function setStatus(t: Target, to: 'active' | 'inactive'): Promise<SpareStatusOutcome> {
    const outcome = await t.control.setStatus(t.id, to, t.master);
    deps.audit.append({ action: 'spare.state_set', subject: t.spare.keyref, at: now(), detail: { seq: t.spare.seq, to, outcome, outside: false } });
    return outcome;
  }

  /** The spare leaves `settling` for `held` with the state the box now knows; both writes are compare-and-sets on `settling`, so a row that moved is left alone. */
  function returnHeld(t: Target, state: PlatformState | undefined): void {
    const { keyref, seq } = t.spare;
    if (state !== undefined && !spares.setPlatformState(keyref, seq, SETTLING, state)) return;
    spares.transition(keyref, seq, SETTLING, { status: 'held' });
  }

  /** Step 3: up to `ACTIVATION_SETTLE_TRIES` asks, `ACTIVATION_SETTLE_MS` apart, until the verifier says `rejected`; the last verdict. */
  async function checked(t: Target, value: Lent): Promise<Verdict> {
    const target = verifyTargetOf(t.verifier, { platform: t.head.platform, at: t.info.location, ...(t.info.verifyHint === undefined ? {} : { hint: t.info.verifyHint }) }, t.master);
    const ask = async (): Promise<Verdict> => {
      try {
        return await t.verifier.verify(value, target);
      } catch {
        // As at KBOX-71 (e): a verifier that throws has not answered.
        return 'unreachable';
      }
    };
    let verdict: Verdict = 'unreachable';
    for (let tries = 0; tries < ACTIVATION_SETTLE_TRIES && verdict !== 'rejected'; tries += 1) {
      await sleep(ACTIVATION_SETTLE_MS);
      verdict = await ask();
    }
    return verdict;
  }

  /**
   * Step 4: the verifier still accepts, so the id set inactive belongs to a key that may be in use. It is set active at once; whatever happens, the
   * binding is cleared (by its id, whatever the row's status), the spare returns to held, and the owner is told. The state is `active` only when
   * the platform said so.
   */
  async function undo(t: Target): Promise<void> {
    let answered: SpareStatusOutcome | undefined;
    try {
      answered = await setStatus(t, 'active');
    } finally {
      const { keyref, seq } = t.spare;
      if (spares.unbind(keyref, seq, t.id)) deps.audit.append({ action: 'spare.unbound', subject: keyref, at: now(), detail: { seq } });
      returnHeld(t, answered === 'done' ? 'active' : 'unknown');
      deps.events.append('box.notice', { code: 'spare_bind_undone', text: SPARE_NOTICES.spare_bind_undone });
    }
  }

  /** The verifier could not be asked: the switch is not confirmed, so it is undone, but the binding was not proven wrong and stays. */
  async function reactivate(t: Target): Promise<void> {
    let answered: SpareStatusOutcome | undefined;
    try {
      answered = await setStatus(t, 'active');
    } finally {
      returnHeld(t, answered === 'done' ? 'active' : 'unknown');
    }
  }

  /** Steps 2 to 4 for one spare that step 1 has moved to `settling`. */
  async function switchOff(t: Target, value: Lent): Promise<void> {
    const { keyref, seq } = t.spare;
    switch (await setStatus(t, 'inactive')) {
      case 'done': {
        const verdict = await checked(t, value);
        if (verdict === 'rejected') {
          if (spares.setPlatformState(keyref, seq, SETTLING, 'inactive')) spares.transition(keyref, seq, SETTLING, { status: 'held' });
        } else if (verdict === 'ok') {
          await undo(t);
        } else {
          await reactivate(t);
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
      case 'unreachable':
        // Step 1 wrote `unknown`: P2 lets a later job try again after SETTLE_RETRY_MS.
        returnHeld(t, undefined);
        return;
    }
  }

  /** One spare, from step 1; a step that throws (the box's own master store failing, KBOX-72) is audited and returns the spare to `held`. */
  async function settleOne(t: Target): Promise<void> {
    const { keyref, seq } = t.spare;
    try {
      const value = lendSpare(t.spare);
      if (value === undefined) return;
      if (!spares.transition(keyref, seq, { status: 'held' }, { status: 'settling' })) return;
      if (!spares.setPlatformState(keyref, seq, SETTLING, 'unknown')) return;
      await switchOff(t, value);
    } catch {
      // The failure is audited with a fixed code (the error's text may hold a key) and the spare is not left settling.
      spares.transition(keyref, seq, SETTLING, { status: 'held' });
      deps.audit.append({ action: 'rotation.drive_failed', subject: keyref, at: now(), detail: { run_id: 'settle', code: 'settle_failed' } });
    }
  }

  /** The next held spare that meets P1 to P4 now and this job has not tried. */
  function next(tried: ReadonlySet<string>): Target | undefined {
    for (const spare of spares.inStatus('held')) {
      if (tried.has(`${spare.keyref}\n${spare.seq}`)) continue;
      const target = targetOf(spare);
      if (target !== undefined) return target;
    }
    return undefined;
  }

  async function job(): Promise<void> {
    const tried = new Set<string>();
    for (let t = next(tried); t !== undefined; t = next(tried)) {
      tried.add(`${t.spare.keyref}\n${t.spare.seq}`);
      await settleOne(t);
    }
  }

  let stopped = false;
  let running: Promise<void> | undefined;

  return {
    start() {
      if (stopped || running !== undefined) return;
      // Nothing to settle now (the usual tick, and every platform without inactive storage): no job is asked for.
      if (next(new Set()) === undefined) return;
      // The job begins in a timer of zero, never inside the caller: a request or a tick makes no status call itself.
      running = new Promise<void>((done) => {
        deps.scheduler.after(0, () => {
          const finished = (): void => {
            running = undefined;
            done();
          };
          if (stopped) return finished();
          void job()
            .catch(() => deps.audit.append({ action: 'rotation.drive_failed', subject: 'settle', at: now(), detail: { run_id: 'settle', code: 'settle_failed' } }))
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
