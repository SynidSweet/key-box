// The rotation unit as one wiring: the orchestrator, reconcile, the paste flow, the key and delivery routes, the executors of the two kinds this
// unit owns (`rotate_key`, `add_key`) and the scheduler's tick. main-core hands it the platform registry when the adapter units build one.
import type { Audit, AuditEvent } from '../ports/audit.ts';
import type { Clock, Scheduler } from '../ports/clock.ts';
import type { Push } from '../ports/push.ts';
import type { Random } from '../ports/random.ts';
import type { Action, ActionKind } from '../pure/actions.ts';
import type { PageContext } from '../pure/words.ts';
import { ApiError } from '../pure/errors.ts';
import { dueDates } from '../pure/scheduler.ts';
import { slotOf } from '../pure/slots.ts';
import { lastBoxRequestEnd } from './approvals.ts';
import type { Approvals, Executor } from './approvals.ts';
import type { Approvers } from './approvers.ts';
import type { CoreParts } from './core.ts';
import { deliveryRoutes, noticeStaleDeliveries } from './deliveries.ts';
import type { Route } from './http.ts';
import { keyRoutes } from './key-routes.ts';
import { newKeyOf } from './new-key.ts';
import type { RotateKey } from './new-key.ts';
import { createOrchestrator } from './orchestrator.ts';
import type { Federation, Orchestrator } from './orchestrator.ts';
import { createPaste, pasteRoutes } from './paste.ts';
import { createProofWatch } from './proof-watch.ts';
import type { ProofWatch } from './proof-watch.ts';
import type { Paste } from './paste.ts';
import { createReconciler } from './reconcile.ts';
import type { Reconciler } from './reconcile.ts';
import { createDeletionDriver } from './delete-run.ts';
import { createDeletionStore } from './deletion-store.ts';
import { createKeyDelete } from './key-delete.ts';
import type { KeyDelete } from './key-delete.ts';
import { createSparePaste } from './spare-paste.ts';
import { createSpareDaily } from './spare-daily.ts';
import type { SpareDaily } from './spare-daily.ts';
import { createSpareSettle } from './spare-settle.ts';
import type { SpareSettle } from './spare-settle.ts';
import { createSpareStore } from './spare-store.ts';
import { createSpareUpkeep } from './spare-upkeep.ts';
import type { SpareStore } from './spare-store.ts';
import { createRotationStore } from './rotation-store.ts';
import type { KeyHead, RotationStore } from './rotation-store.ts';
import { createsByPaste, isPasteSource as pasteSource, kitFor, overlapOf, proposalRefusal, rotationSourceOf, usableSpares } from './rotation-ports.ts';
import type { RotationRefusal, RotationSource } from './rotation-ports.ts';
import { createSpareTaker } from './spare-take.ts';
import type { SpareSweep } from './spare-take.ts';
import type { PlatformSource, Point } from './rotation-ports.ts';

const HOUR_MS = 3600_000;
const TICK_MS = HOUR_MS;
const RECONCILE_MS = 24 * HOUR_MS;
/** A key whose last run failed is not tried again by the schedule for this long: one notice per day at most. */
const AFTER_FAILURE_MS = 24 * HOUR_MS;
/** A request the scheduler opened and the owner refused is not opened again for this long after the refusal (KBOX-52). */
const AFTER_REFUSAL_MS = 7 * 24 * HOUR_MS;
/** One that expired unanswered, for this long after the expiry (KBOX-52). */
const AFTER_EXPIRY_MS = 24 * HOUR_MS;
/** The fixed codes a failed part of the schedule is audited with (`rotation.drive_failed`). */
type ScheduleFault = 'tick_failed' | 'resume_failed' | 'reconcile_failed' | 'watch_failed' | 'pool_check_failed';
/** The part of the schedule each code names, recorded as the audit row's `run_id`. */
const PART_OF: Readonly<Record<ScheduleFault, string>> = { tick_failed: 'tick', resume_failed: 'resume', reconcile_failed: 'reconcile', watch_failed: 'watch', pool_check_failed: 'pool' };

export interface RotationDeps {
  readonly parts: CoreParts;
  readonly approvals: Pick<Approvals, 'propose' | 'sweep'>;
  /** KBOX-62: what a deletion records on approvals: expiring those naming its key, its result, and start-up's repair. */
  readonly approvalRecords: Pick<Approvals, 'expireNaming' | 'executed' | 'interruptOne' | 'waiting' | 'pending'>;
  readonly approvers: Approvers;
  readonly push: Push;
  readonly clock: Clock;
  readonly scheduler: Scheduler;
  readonly random: Random;
  readonly audit: Audit;
  readonly source: PlatformSource;
  readonly checkpoint?: (point: Point) => void | Promise<void>;
  /** A fixed code for the journal, never a value (the paste's held-value check names a keyref and generation it cannot read). */
  readonly journal?: (code: string) => void;
  /** KBOX-55: the box's identity and the scanner's sink, once core has both a domain and an audience; a box-made key's proof needs them. */
  readonly federation?: Federation;
}

export interface Rotation {
  readonly store: RotationStore;
  /** KBOX-68: the spare key pool's store, beside the rotation store; its settling rows were returned to held before this was handed out. */
  readonly spares: SpareStore;
  readonly orchestrator: Orchestrator;
  readonly reconciler: Reconciler;
  /** KBOX-51 step 10 as amended: the proof watch, the one exit from `grace` for a rotated generation. */
  readonly watch: ProofWatch;
  /** KBOX-73: the daily pool check, its own background job after each daily reconcile (and the start-up one), like the proof watch. */
  readonly daily: SpareDaily;
  /** KBOX-72: the settle job the tick and a submit ask for. Exposed beside `watch` so a test starts it without the tick's sweep; `run()`'s stop stops it. */
  readonly settle: Pick<SpareSettle, 'start' | 'idle'>;
  readonly paste: Paste;
  /** KBOX-62: the deletion's check, executor, page facts and start-up settle (its executor is also in `executors`). */
  readonly deletion: KeyDelete;
  /** KBOX-71: what a `rotate_key` approval page says of the key's spares: how many are usable when the rotation takes one. */
  pageFacts(action: Action): Pick<PageContext, 'sparesUsable'>;
  readonly routes: readonly Route[];
  /** Executors for `openApproveCore`: an approved `rotate_key` or `add_key`. */
  readonly executors: Partial<Readonly<Record<ActionKind, Executor>>>;
  /** Opens what is due: ordinary keys start a run, admin and master keys open their approval or paste task, once. */
  tick(): void;
  /**
   * Starts rotation without waiting on any port (review N4): arms the hourly tick and the daily reconcile, and in the background resumes
   * unfinished runs, then reconciles, then ticks, each audited when it fails. The proof watch and the daily pool check (KBOX-73) each sweep as their own job after the start-up tick and
   * after each daily reconcile is re-armed, so a platform call that never answers holds back nothing else. Returns the stop, which also stops
   * the orchestrator's run timers and the watch; start-up work not begun when it is called is not begun.
   */
  run(): () => void;
  /**
   * Resolves when the start-up work has ended and every run this process works on has finished or waits for a clock, and the proof watch is not
   * working (a sweep waiting on its 60 s gap counts as waiting) and no settle job (KBOX-72) is asked for or running, and no daily pool check sweep (KBOX-73) is running.
   */
  idle(): Promise<void>;
}

export function openRotation(deps: RotationDeps): Rotation {
  const { parts } = deps;
  const store = createRotationStore(parts.db, deps.clock, parts.hub);
  const ledgers = createDeletionStore(parts.db, deps.clock, parts.hub);
  const spares = createSpareStore(parts.db, deps.clock, parts.vault);
  // KBOX-68: a settling spare's job died with the previous process; it is back in the pool before the first tick.
  spares.returnSettling();
  /** KBOX-62: a key being deleted takes no other action: every pending approval and paste task naming it expires. */
  const expireNaming = (keyref: string): void => {
    deps.approvalRecords.expireNaming(keyref);
    paste.expireNaming(keyref);
  };
  const deletionDriver = createDeletionDriver({ store, ledgers, spares, source: deps.source, vault: parts.vault, audit: deps.audit, events: parts.events, push: deps.push, clock: deps.clock, approvals: deps.approvalRecords, expireNaming });
  // KBOX-71: step 3 of a run of origin `spare`, over the same meta.db, vault and platform source as the orchestrator.
  const taker = createSpareTaker({ ...deps.source, store, spares, vault: parts.vault, clock: deps.clock, scheduler: deps.scheduler, audit: deps.audit, events: parts.events });
  /** The tick sees the taker only through its sweep port. */
  const sweep: SpareSweep = taker;
  const orchestrator = createOrchestrator({ ...deps.source, store, meta: parts.meta, vault: parts.vault, clock: deps.clock, scheduler: deps.scheduler, random: deps.random, audit: deps.audit, events: parts.events, push: deps.push, deletion: deletionDriver, spares: taker, ...(deps.checkpoint === undefined ? {} : { checkpoint: deps.checkpoint }), ...(deps.federation === undefined ? {} : { federation: deps.federation }) });
  const reconciler = createReconciler({ ...deps.source, store, audit: deps.audit, events: parts.events, clock: deps.clock, orchestrator });
  const watch = createProofWatch({ ...deps.source, store, ledgers, spares, vault: parts.vault, audit: deps.audit, clock: deps.clock, scheduler: deps.scheduler });
  /** KBOX-69, KBOX-62: the key has an open deletion or a pending `delete_key`, so no spare may join it. */
  const deleting = (keyref: string): boolean =>
    ledgers.isOpen(keyref) || deps.approvalRecords.pending('delete_key').some((a) => a.action.kind === 'delete_key' && a.action.keyref === keyref);
  const journal = deps.journal === undefined ? {} : { journal: deps.journal };
  // KBOX-72: the settle job, asked for by the tick and by a submit that held a value; it keeps bound spares inactive at the platform.
  const settle = createSpareSettle({ ...deps.source, store, spares, vault: parts.vault, clock: deps.clock, scheduler: deps.scheduler, audit: deps.audit, events: parts.events });
  // KBOX-73: the daily pool check; it tells the settle job of a spare switched on outside the box.
  const daily = createSpareDaily({ ...deps.source, store, spares, vault: parts.vault, deleting, clock: deps.clock, audit: deps.audit, events: parts.events, settle, ...journal });
  const sparePaste = createSparePaste({ store, spares, vault: parts.vault, source: deps.source, clock: deps.clock, deleting, ...journal });
  const paste = createPaste({ db: parts.db, approvers: deps.approvers, clock: deps.clock, random: deps.random, audit: deps.audit, events: parts.events, push: deps.push, meta: parts.meta, source: deps.source, orchestrator, store, vault: parts.vault, spares: sparePaste, pool: spares, settle, ...journal });
  const deletion = createKeyDelete({ store, ledgers, spares, source: deps.source, vault: parts.vault, meta: parts.meta, approvals: deps.approvalRecords, expireNaming, orchestrator, audit: deps.audit, clock: deps.clock, random: deps.random, ...(deps.checkpoint === undefined ? {} : { checkpoint: deps.checkpoint }) });
  const delivery = { store, vault: parts.vault, audit: deps.audit, events: parts.events, clock: deps.clock };
  const routes = [
    ...keyRoutes({ store, meta: parts.meta, orchestrator, approvals: deps.approvals, paste, spares: sparePaste, pool: spares, source: deps.source, random: deps.random, clock: deps.clock }),
    ...deliveryRoutes(delivery),
    ...pasteRoutes(paste),
  ];
  /** KBOX-34: this stored key's next value is made on the phone (asked of its own kit, KBOX-55). */
  const isPasteSource = (key: Pick<KeyHead, 'platform' | 'keyref'>): boolean => pasteSource(deps.source, key);
  /** KBOX-71: where this stored key's next value comes from now: its issuer (a run), a paste, or its next spare. */
  const sourceOf = (key: KeyHead): RotationSource => rotationSourceOf(deps.source, spares, key, deps.clock.now());
  const pageFacts: Rotation['pageFacts'] = (action) => {
    const head = action.kind === 'rotate_key' ? store.key(action.keyref) : undefined;
    return head === undefined || sourceOf(head) !== 'spare' ? {} : { sparesUsable: usableSpares(spares, head, deps.clock.now()) };
  };

  const executors: Rotation['executors'] = {
    delete_key: deletion.executor,
    add_key: async (a) => {
      const action = a.action;
      if (action.kind !== 'add_key') return { result: 'failed', reason: 'wrong_kind' };
      // A new key is asked of its platform (KBOX-55: never of a stored key's own kit).
      if (createsByPaste(deps.source.platform(action.platform))) return { result: 'failed', reason: 'paste_required' };
      if (!overlapOf(deps.source.platform(action.platform))) return { result: 'failed', reason: 'overlap_needs_paste' };
      const key = newKeyOf(action, deps.source);
      if (store.keyExists(key.keyref)) return { result: 'failed', reason: 'key_exists' };
      const created = await orchestrator.create(key);
      if (action.label !== undefined) parts.meta.putGrant(key.keyref, action.label);
      return created.status === 'works' ? { result: 'done' } : { result: 'failed', reason: 'create_failed' };
    },
    rotate_key: (a) => {
      const action = a.action;
      if (action.kind !== 'rotate_key') return Promise.resolve({ result: 'failed', reason: 'wrong_kind' });
      const head = store.key(action.keyref);
      if (head === undefined) return Promise.resolve({ result: 'failed', reason: 'unknown_key' });
      // A paste-source key is rotated by the paste, which is its approval (KBOX-12); an approval alone has no new value to store. One with a
      // usable spare is rotated by this approval, taking the spare (KBOX-71); a source that became `paste` meanwhile answers as a paste key.
      const by = sourceOf(head);
      if (by === 'paste') return Promise.resolve({ result: 'failed', reason: 'paste_required' });
      try {
        orchestrator.start({ keyref: action.keyref, origin: by === 'spare' ? 'spare' : 'approval' });
        return Promise.resolve({ result: 'done' });
      } catch (error) {
        if (error instanceof ApiError && error.code === 'conflict') return Promise.resolve({ result: 'failed', reason: 'run_exists' });
        if (error instanceof ApiError && error.detail !== undefined && 'code' in error.detail && error.detail.code === 'pool_empty') return Promise.resolve({ result: 'failed', reason: 'pool_empty' });
        throw error;
      }
    },
  };

  const openRequest = (key: KeyHead): void => {
    const { keyref } = key;
    const action: RotateKey = { kind: 'rotate_key', keyref };
    // KBOX-71: a key with a usable spare is asked one approval (the pool removes the paste, not the tap).
    if (sourceOf(key) === 'paste') {
      paste.open({ action, requester: { kind: 'box' } });
      store.setStatus(keyref, 'awaiting_paste');
    } else {
      deps.approvals.propose({ action, requester: { kind: 'box' } });
      store.setStatus(keyref, 'awaiting_approval');
    }
  };

  /**
   * One part of the schedule (review N2): a throw is audited with the part's fixed code and the schedule goes on, so a failed sweep or one bad
   * key never stops the others and never reaches a timer (where it would end core).
   */
  const scheduled = (subject: string, code: ScheduleFault, work: () => void): void => {
    try {
      work();
    } catch {
      deps.audit.append(faultOf(subject, code));
    }
  };
  const faultOf = (subject: string, code: ScheduleFault): AuditEvent => ({ action: 'rotation.drive_failed', subject, at: deps.clock.now(), detail: { run_id: PART_OF[code], code } });
  // KBOX-73: low water and the last three parts of the tick's sweep; the work of each key or ref is in its own guard.
  const upkeep = createSpareUpkeep({
    store,
    spares,
    vault: parts.vault,
    paste,
    refusal: (keyref) => sparePaste.openRefusal(keyref),
    clock: deps.clock,
    audit: deps.audit,
    events: parts.events,
    guard: (subject, work) => scheduled(subject, 'tick_failed', work),
  });

  /**
   * KBOX-52 as amended by KBOX-71: whether a wait after the scheduler's last request for this slot still runs, whatever the key's source now
   * (spares can run out after a refused approval): the latest box approval ended `denied` less than 7 days ago or `expired` less than 24 h
   * ago, or the latest box paste task expired less than 24 h ago. A manual rotation never asks this.
   */
  const requestWaits = (slot: string, now: number): boolean => {
    const ended = lastBoxRequestEnd(parts.db, slot);
    const approvalWaits = ended !== undefined && now - ended.at < (ended.outcome === 'denied' ? AFTER_REFUSAL_MS : AFTER_EXPIRY_MS);
    const expired = paste.lastExpiredAt(slot);
    return approvalWaits || (expired !== undefined && now - expired < AFTER_EXPIRY_MS);
  };

  /** The key and code pairs this process already skipped (KBOX-57: one notice and one audit row per key and code while core runs). */
  const refused = new Set<string>();
  const refusedOnce = (keyref: string, code: RotationRefusal): void => {
    const pair = `${keyref} ${code}`;
    if (refused.has(pair)) return;
    deps.audit.append({ action: 'rotation.refused', subject: keyref, at: deps.clock.now(), detail: { code } });
    parts.events.append('box.notice', { code, text: 'rotation skipped' });
    refused.add(pair);
  };

  /** KBOX-62, KBOX-52: a key being deleted, or with a delete waiting for the owner, is skipped by the tick and takes no staggering day. */
  const heldForDeletion = (keyref: string, waiting: ReadonlySet<string>): boolean => ledgers.isOpen(keyref) || waiting.has(slotOf({ kind: 'delete_key', keyref }));

  const tickKey = (key: KeyHead, now: number, due: ReadonlyMap<string, number>, waiting: ReadonlySet<string>): void => {
    const slot = slotOf({ kind: 'rotate_key', keyref: key.keyref });
    const pending = waiting.has(slot) || paste.hasPending(slot);
    if ((key.status === 'awaiting_approval' || key.status === 'awaiting_paste') && !pending && store.activeRunOf(key.keyref) === undefined) store.setStatus(key.keyref, 'works');
    const at = due.get(key.keyref);
    if (at === undefined || at > now || pending || store.activeRunOf(key.keyref) !== undefined) return;
    const current = store.gens(key.keyref).find((g) => g.status === 'current');
    if (current === undefined) return;
    // KBOX-55: a box-made key is due only once an STS exchange signed with its current generation has succeeded; until then the owner has
    // no pool that trusts the box, so nothing is asked and nothing is noticed (a manual rotation still opens one).
    if (kitFor(deps.source, key)?.boxKey !== undefined && current.provedAt === null) return;
    const last = store.runs().filter((r) => r.keyref === key.keyref).at(-1);
    // KBOX-52: no sooner than 24 hours after the failure itself (the schema refuses a failed run without its failure time).
    if (last?.state === 'failed' && now - (last.failedAt ?? last.openedAt) < AFTER_FAILURE_MS) return;
    if (key.class !== 'ordinary' && requestWaits(slot, now)) return;
    // KBOX-34: an ordinary key on a paste-source platform has no issuer; the box holds no such key and never runs it as an api run.
    if (key.class === 'ordinary' && isPasteSource(key)) return;
    // KBOX-57, KBOX-58: a stored location the entry now refuses, no master (or two) where a run makes the key, or no verifier that applies to it
    // where a paste would, is skipped: recorded once per key and code; nothing is rewritten.
    const info = store.keyInfo(key.keyref);
    const placed = proposalRefusal(deps.source, key, info, { spares, now });
    if (placed !== 'ok') {
      refusedOnce(key.keyref, placed);
      return;
    }
    if (key.class === 'ordinary') orchestrator.start({ keyref: key.keyref, origin: 'schedule' });
    else openRequest(key);
  };

  const tick = (): void => {
    scheduled('tick', 'tick_failed', () => deps.approvals.sweep());
    // KBOX-71, KBOX-73 the tick's sweep, each part in its own guard: spares left claimed by ended runs, then the files of settled taken spares.
    scheduled('tick', 'tick_failed', () => sweep.releaseEnded());
    scheduled('tick', 'tick_failed', () => sweep.cleanTaken());
    // KBOX-72: the settle job is only asked for here (it never runs inside the tick); one already running is joined.
    scheduled('tick', 'tick_failed', () => settle.start());
    // KBOX-73, the rest of the sweep: a row with no file is lost, a proven row's leftover file goes, a row of an erased key is key_gone.
    scheduled('tick', 'tick_failed', () => upkeep.markLost());
    scheduled('tick', 'tick_failed', () => upkeep.deleteProvenFiles());
    scheduled('tick', 'tick_failed', () => upkeep.markKeyGone());
    scheduled('tick', 'tick_failed', () => {
      const now = deps.clock.now();
      const waiting = new Set(parts.meta.snapshot().approvals.map((a) => a.slot));
      const keys = store.keys().filter((k) => !heldForDeletion(k.keyref, waiting));
      const due = dueDates(keys.map((k) => ({ keyref: k.keyref, class: k.class, rotateEveryDays: k.rotateEveryDays, graceHours: k.graceHours, lastRotatedAt: k.rotatedAt, expiresAt: k.expiresAt, manual: false })));
      for (const key of keys) scheduled(key.keyref, 'tick_failed', () => tickKey(key, now, due, waiting));
    });
    // KBOX-73: low water, after the due keys (its own slot, so it never waits on theirs).
    scheduled('tick', 'tick_failed', () => upkeep.lowWater());
    scheduled('tick', 'tick_failed', () => noticeStaleDeliveries(delivery));
  };

  /** Start-up work and daily reconciles in flight: `idle()` waits for them, so the stores are not closed under them. */
  const inBackground = new Set<Promise<void>>();
  const background = (job: Promise<void>): void => {
    inBackground.add(job);
    void job.finally(() => inBackground.delete(job));
  };

  /** The start-up and daily work that awaits ports: a throw is audited and the start or the loop goes on. */
  const scheduledAsync = async (subject: 'resume' | 'reconcile' | 'watch' | 'pool', code: ScheduleFault, work: () => Promise<void>): Promise<void> => {
    try {
      await work();
    } catch {
      deps.audit.append(faultOf(subject, code));
    }
  };

  return {
    store,
    spares,
    orchestrator,
    reconciler,
    watch,
    daily,
    settle,
    paste,
    deletion,
    pageFacts,
    routes,
    executors,
    tick,
    run() {
      let stopped = false;
      let cancelTick = (): void => undefined;
      let cancelReconcile = (): void => undefined;
      // Each its own job, never awaited by another and never in `inBackground`: a sweep still running is joined, not doubled (ruling 4). The proof watch
      // and the daily pool check (KBOX-73) both start after a reconcile; a platform call of one that never answers holds back neither the other nor a reconcile.
      const sweep = (): void => {
        if (stopped) return;
        void scheduledAsync('watch', 'watch_failed', () => watch.run());
        void scheduledAsync('pool', 'pool_check_failed', () => daily.run());
      };
      const loopTick = (): void => {
        if (stopped) return;
        cancelTick = deps.scheduler.after(TICK_MS, loopTick);
        tick();
      };
      const loopReconcile = (): void => {
        if (stopped) return;
        background(
          scheduledAsync('reconcile', 'reconcile_failed', () => reconciler.run()).finally(() => {
            if (stopped) return;
            cancelReconcile = deps.scheduler.after(RECONCILE_MS, loopReconcile);
            sweep();
          }),
        );
      };
      cancelTick = deps.scheduler.after(TICK_MS, loopTick);
      cancelReconcile = deps.scheduler.after(RECONCILE_MS, loopReconcile);
      // KBOX-51: reconcile on start runs after resume has re-leased the unfinished runs; neither holds back the caller (a port may hang).
      background(
        (async (): Promise<void> => {
          await scheduledAsync('resume', 'resume_failed', () => orchestrator.resume());
          if (stopped) return;
          await scheduledAsync('reconcile', 'reconcile_failed', () => reconciler.run());
          if (stopped) return;
          tick();
          sweep();
        })(),
      );
      return () => {
        stopped = true;
        cancelTick();
        cancelReconcile();
        watch.stop();
        daily.stop();
        settle.stop();
        orchestrator.stop();
      };
    },
    async idle() {
      while (inBackground.size > 0) await Promise.all([...inBackground]);
      await watch.idle();
      await daily.idle();
      await settle.idle();
      await orchestrator.idle();
    },
  };
}
