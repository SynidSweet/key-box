// KBOX-62: one step of a deletion's run (origin `delete`, state `revoking` for its whole life). The orchestrator owns the lease, the timers,
// resume and the notice of a step that throws; this file owns what a step does: stop the key's use, end the batch where the box can, prove it
// dead twice at least a minute apart on proven evidence only, retire it, and once nothing is live erase the vault files and the rows. Each
// step is safe to repeat; nothing is erased before the confirmation is written.
import type { Audit } from '../ports/audit.ts';
import type { Clock } from '../ports/clock.ts';
import type { EventLog } from '../ports/events.ts';
import type { Push } from '../ports/push.ts';
import type { Vault } from '../ports/vault.ts';
import { retryDelayMs } from '../pure/rotation-machine.ts';
import { spareRef } from '../pure/spares.ts';
import { deletePush } from '../pure/words.ts';
import type { Approvals } from './approvals.ts';
import type { DeletionStore, Ledger } from './deletion-store.ts';
import { confirmRevoked, end, enderOf, revokeTargetOf } from './revoke-confirm.ts';
import type { Ender, RevokeTarget } from './revoke-confirm.ts';
import { kitFor, revokeMasterOf } from './rotation-ports.ts';
import type { DeletePoint, PlatformKit, PlatformSource } from './rotation-ports.ts';
import type { GenRow, KeyHead, RotationStore, RunRow } from './rotation-store.ts';
import { endSpares, endedByBox, liveSparesOf, spareTargetOf } from './spare-ending.ts';
import type { Spare, SpareStore } from './spare-store.ts';

/** The least time between the two dead verdicts (ruling M1: enforced, a restart included). */
export const DEAD_GAP_MS = 60_000;

/** What a deletion step asks of the orchestrator that drives it: a timer for the run, and the checkpoint seam. */
export interface DeletionContext {
  later(ms: number): void;
  point(p: DeletePoint): Promise<void>;
}

export interface DeletionDriver {
  /** `wait`: a timer was set (`later`); `continue`: step again (an erased run is gone, which ends the drive). */
  step(run: RunRow, ctx: DeletionContext): Promise<'continue' | 'wait'>;
}

export interface DeletionRunDeps {
  readonly store: RotationStore;
  readonly ledgers: DeletionStore;
  /** KBOX-74: the key's spares are ended, proven and erased with it. */
  readonly spares: Pick<SpareStore, 'list' | 'get'>;
  readonly source: PlatformSource;
  readonly vault: Vault;
  readonly audit: Audit;
  readonly events: EventLog;
  readonly push: Push;
  readonly clock: Clock;
  readonly approvals: Pick<Approvals, 'executed'>;
  /** Expires every pending approval and paste task naming the key (a writer that slipped in is undone). */
  readonly expireNaming: (keyref: string) => void;
}

const isLive = (g: GenRow): boolean => g.status === 'current' || g.status === 'grace';

/** One value of a batch: how it is asked about, and whether a listing may prove it dead. */
interface Member {
  readonly target: RevokeTarget;
  readonly listing: boolean;
}
/** The weakest ender among the live generations: the owner before a retirer before the issuer (who must act for the deletion to go on). */
const WEAKEST: readonly Ender[] = ['owner', 'retirer', 'issuer'];

export function createDeletionDriver(deps: DeletionRunDeps): DeletionDriver {
  const { store, ledgers, vault } = deps;
  const now = (): number => deps.clock.now();

  /** Every value of the batch proven revoked; a master's own current generation is never confirmed by a listing (its value is what one needs). */
  const allRevoked = async (members: readonly Member[]): Promise<boolean> => {
    for (const { target, listing } of members) {
      if (!(await confirmRevoked(target, listing))) return false;
    }
    return true;
  };

  /** The one notice and push of a deletion, sent with `notified` set first, so a restart sends neither again. */
  const notifyOnce = (run: RunRow, head: KeyHead | undefined, which: 'end' | 'unconfirmed'): void => {
    if (!ledgers.markNotified(run.runId)) return;
    deps.events.append('box.notice', { code: 'delete_waiting', text: 'key deletion waiting' });
    if (head !== undefined) deps.push.send(deletePush(which, head.name, head.platform));
  };

  /** Not proven dead (or no kit or master): the first verdict cleared, one more attempt, the notice once, the audit once per run, the backoff. */
  const unconfirmed = (run: RunRow, ledger: Ledger, head: KeyHead | undefined, kit: PlatformKit | undefined, live: readonly GenRow[], spares: readonly Spare[], ctx: DeletionContext): 'wait' => {
    if (ledger.deadSeenAt !== null) ledgers.setDeadSeen(run.runId, null);
    const attempts = run.attempts + 1;
    store.update(run.runId, { attempts });
    notifyOnce(run, head, 'unconfirmed');
    if (attempts === 1) {
      // A spare the box ends through its entry's spare control weighs like a retirer; every other spare is the owner's.
      const enders = kit === undefined ? ['owner' as const] : [...live.map((g) => enderOf(kit, g.platformKeyId)), ...spares.map((s) => (endedByBox(kit, s) ? ('retirer' as const) : ('owner' as const)))];
      const ender = WEAKEST.find((e) => enders.includes(e)) ?? 'owner';
      deps.audit.append({ action: 'key.delete_unconfirmed', subject: run.keyref, at: now(), detail: { run_id: run.runId, ender } });
    }
    ctx.later(retryDelayMs(attempts - 1));
    return 'wait';
  };

  /** Every vault file of the key: by its generation rows and by listing the vault (a crash between a put and its row leaves a file with no row). */
  const retireFiles = (keyref: string): void => {
    for (const gen of new Set([...store.gens(keyref).map((g) => g.gen), ...vault.generations(keyref)])) vault.retire(keyref, gen);
  };

  /** Every spare file of the key (KBOX-74): by its rows, and by listing `spares/<keyref>` (a file with no row is deleted too). */
  const retireSpareFiles = (keyref: string): void => {
    const ref = spareRef(keyref);
    for (const seq of new Set([...deps.spares.list(keyref).map((s) => s.seq), ...vault.generations(ref)])) vault.retire(ref, seq);
  };

  const erase = async (run: RunRow, ledger: Ledger, ctx: DeletionContext): Promise<'continue'> => {
    retireFiles(run.keyref);
    retireSpareFiles(run.keyref);
    await ctx.point('delete_vault_retired');
    // Again right before the transaction: a generation or a spare written between the loop and here has its file deleted too.
    retireFiles(run.keyref);
    retireSpareFiles(run.keyref);
    const erased = ledgers.erase(run.keyref, run.runId);
    await ctx.point('delete_erased');
    deps.audit.append({ action: 'key.deleted', subject: run.keyref, at: now(), detail: { run_id: run.runId, platform: ledger.platform, gens: erased.gens, destinations: erased.destinations } });
    deps.approvals.executed(ledger.approvalId, 'done', 'ok');
    return 'continue';
  };

  async function step(run: RunRow, ctx: DeletionContext): Promise<'continue' | 'wait'> {
    const ledger = ledgers.ofRun(run.runId);
    if (ledger === undefined) {
      store.update(run.runId, { state: 'abandoned' });
      deps.audit.append({ action: 'rotation.drive_failed', subject: run.keyref, at: now(), detail: { run_id: run.runId, code: 'delete_unlinked' } });
      return 'continue';
    }
    if (ledger.confirmedAt !== null) return erase(run, ledger, ctx);
    ledgers.stopUse(run.keyref);
    deps.expireNaming(run.keyref);

    const live = store.gens(run.keyref).filter(isLive);
    const spares = liveSparesOf(deps.spares, vault, run.keyref);
    if (live.length === 0 && spares.length === 0) {
      ledgers.confirm(run.runId);
      await ctx.point('delete_confirmed');
      return 'continue';
    }
    const head = store.key(run.keyref);
    const kit = head === undefined ? undefined : kitFor(deps.source, head);
    if (head === undefined || kit === undefined) return unconfirmed(run, ledger, head, kit, live, spares, ctx);
    if (!ledger.notified && (live.some((g) => enderOf(kit, g.platformKeyId) === 'owner') || spares.some((s) => !endedByBox(kit, s)))) notifyOnce(run, head, 'end');
    const fresh = ledgers.ofRun(run.runId) ?? ledger;

    // Strict order (KBOX-74): the first batch is every live spare with the grace generations (ascending); the current generation only when none is left.
    const grace = live.filter((g) => g.status === 'grace').sort((a, b) => a.gen - b.gen);
    const first = grace.length > 0 || spares.length > 0;
    const gens = first ? grace : live;
    const batchSpares = first ? spares : [];
    const info = store.keyInfo(run.keyref);
    // The master the batch is ended and asked about with: a master key's own current value, any other key its platform's master.
    const master = revokeMasterOf(deps.source, vault, head, info);
    if (master === undefined) return unconfirmed(run, fresh, head, kit, live, spares, ctx);
    const genMembers: Member[] = gens.map((gen) => ({ target: revokeTargetOf(vault, head, info, kit, gen, master), listing: !(head.class === 'master' && gen.status === 'current') }));
    const members: Member[] = [...genMembers, ...batchSpares.map((spare) => ({ target: spareTargetOf(vault, head, info, kit, spare, master), listing: true }))];

    if (fresh.deadSeenAt === null) {
      for (const { target } of genMembers) await end(target);
      // A throw from the spare control is this step's own failure: it reaches the orchestrator, which audits it and tries the run again.
      // Each answer is audited as it comes; none holds the batch back or lets it through: the evidence alone decides (KBOX-74).
      await endSpares(kit, batchSpares, master, ({ spare, outcome }) => deps.audit.append({ action: 'spare.state_set', subject: run.keyref, at: now(), detail: { seq: spare.seq, to: 'inactive', outcome, outside: false } }));
      await ctx.point('delete_end_called');
      if (!(await allRevoked(members))) return unconfirmed(run, fresh, head, kit, live, spares, ctx);
      ledgers.setDeadSeen(run.runId, now());
      await ctx.point('delete_dead_seen');
      ctx.later(DEAD_GAP_MS);
      return 'wait';
    }
    const since = now() - fresh.deadSeenAt;
    if (since < DEAD_GAP_MS) {
      ctx.later(DEAD_GAP_MS - since);
      return 'wait';
    }
    // The second verdict asks the evidence only: no second end call.
    if (!(await allRevoked(members))) return unconfirmed(run, fresh, head, kit, live, spares, ctx);
    const last = gens.length === live.length && batchSpares.length === spares.length;
    const seqs = batchSpares.map((s) => s.seq);
    ledgers.retireBatch(run.keyref, run.runId, gens.map((g) => g.gen), last, seqs);
    // KBOX-74: the proof is committed; now the spare files go (a crash between is finished by the sweep, KBOX-73).
    for (const seq of seqs) {
      if (deps.spares.get(run.keyref, seq)?.status === 'proven') deps.audit.append({ action: 'spare.proven', subject: run.keyref, at: now(), detail: { seq } });
      vault.retire(spareRef(run.keyref), seq);
    }
    for (let i = 0; i < gens.length; i += 1) deps.audit.append({ action: 'key.revoked', subject: run.keyref, at: now() });
    if (last) await ctx.point('delete_confirmed');
    return 'continue';
  }

  return { step };
}
