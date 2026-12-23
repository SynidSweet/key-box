// KBOX-73: the daily pool check. After each daily reconcile one background job, never in front of another and never doubled, keeps the box's rows
// of the key's spares true to what the platform says, in three parts for each key that has a pool (admin, paste-source, not being deleted):
//  - bound spares (an entry with `spares`, a unique master, one complete listing per platform): the listed expiry, and a death or a change of
//    recorded state by `planBound`; a spare switched on outside the box is set inactive again by the settle job (told it is an outside case);
//  - the rebind of a spare held unbound, by KBOX-69 step 6's matching and two-way check (`spare-binding.ts`), once `bindsWith` is proven;
//  - live spares (unbound, or on an entry without inactive storage, Stripe included): the key's verifier asks; `rejected` kills the spare.
// Only a `held` or `dead` bound spare is read (a `settling` or `claimed` one is some other job's); every write is a compare-and-set on the status,
// the state and the platform key id the sweep read, and a write that changes no row ends the sweep's work on that spare: a row that changed since
// is left for the next sweep. A spare that settle step 4 undid (`bindUndoneAt`) is never rebound. Each spare runs in its own guard, so one that
// fails stops only itself. A spare's value is read only to match or verify it and is never written to an audit row, an event or the journal.
import type { Audit } from '../ports/audit.ts';
import type { Clock } from '../ports/clock.ts';
import type { EventLog } from '../ports/events.ts';
import type { SpareControl, SpareListing, Verifier } from '../ports/issuer.ts';
import type { Lent } from '../ports/types.ts';
import type { Vault } from '../ports/vault.ts';
import { VaultError } from '../pure/errors.ts';
import { SPARE_NOTICES } from '../pure/schemas.ts';
import { planBound, spareRef } from '../pure/spares.ts';
import type { BoundPlan, DeadCode } from '../pure/spares.ts';
import type { HeldValuesDeps } from './held-values.ts';
import { isPasteSource, kindOfStored, kitFor, verifierFor, verifyTargetOf } from './rotation-ports.ts';
import type { PlatformKit, PlatformSource } from './rotation-ports.ts';
import type { KeyHead, KeyInfo, RotationStore } from './rotation-store.ts';
import { isReservedName, noOtherFits, uniqueMatch } from './spare-binding.ts';
import type { SettleStarter, SpareId } from './spare-settle.ts';
import type { Expected, Spare, SpareStore } from './spare-store.ts';

export interface SpareDaily {
  /** One sweep. A sweep still running is returned, never doubled. A part that throws is audited (`rotation.drive_failed` `pool_check_failed`) and the sweep goes on. */
  run(): Promise<void>;
  /** Ends the check: no later run does anything, and a running sweep starts no further spare. */
  stop(): void;
  /** Resolves once no sweep is running. A sweep waiting on a platform that never answers is running. */
  idle(): Promise<void>;
}

export interface SpareDailyDeps extends Pick<PlatformSource, 'platform' | 'master'> {
  readonly store: Pick<RotationStore, 'keys' | 'key' | 'keyInfo' | 'gens'>;
  readonly spares: Pick<SpareStore, 'inStatus' | 'list' | 'transition' | 'setPlatformState' | 'refreshExpiry' | 'rebind'>;
  readonly vault: Pick<Vault, 'lend' | 'generations'>;
  /** KBOX-62: the key has an open deletion or a pending `delete_key`. */
  readonly deleting: (keyref: string) => boolean;
  readonly clock: Clock;
  readonly audit: Audit;
  readonly events: EventLog;
  readonly settle: SettleStarter;
  /** A fixed code for the journal when a held value cannot be read; never a value. */
  readonly journal?: (code: string) => void;
}

/** What one sweep found that is told once, after every key: the deaths the verifier caused, spares switched on outside, and which of those. */
interface Tally {
  verifierDeaths: number;
  readonly outside: SpareId[];
}

/** The key as a sweep reads it: its rows (the sweep's first read) and everything it asks of the key. */
interface Subject {
  readonly head: KeyHead;
  readonly info: KeyInfo;
  readonly kit: PlatformKit;
  readonly held: readonly Spare[];
  readonly dead: readonly Spare[];
}

type Verdict = 'ok' | 'rejected' | 'unreachable';

export function createSpareDaily(deps: SpareDailyDeps): SpareDaily {
  const { spares } = deps;
  const held: HeldValuesDeps = { store: deps.store, vault: deps.vault, ...(deps.journal === undefined ? {} : { journal: deps.journal }) };
  const now = (): number => deps.clock.now();
  const died = (spare: Spare, code: DeadCode): void => deps.audit.append({ action: 'spare.dead', subject: spare.keyref, at: now(), detail: { seq: spare.seq, code } });

  let stopped = false;
  let current: Promise<void> | undefined;

  /** A part of the sweep: a throw is audited with the subject (the error's text may hold a key) and the sweep goes on. */
  async function tried(subject: string, work: () => Promise<void> | void): Promise<void> {
    try {
      await work();
    } catch {
      deps.audit.append({ action: 'rotation.drive_failed', subject, at: now(), detail: { run_id: 'pool', code: 'pool_check_failed' } });
    }
  }

  /** The spare's own file, lent; undefined when the vault says it is absent (the tick's sweep marks such a row lost). */
  function lend(spare: Spare): Lent | undefined {
    try {
      return deps.vault.lend(spareRef(spare.keyref), spare.seq);
    } catch (error) {
      if (error instanceof VaultError && error.failure === 'unknown_key') return undefined;
      throw error;
    }
  }

  // --- bound spares ---------------------------------------------------------------------------------------------------------------------

  /** What a spare's row was when it was read: every write of the daily check compares on it, so a row that moved since is left alone. */
  const readOf = (spare: Spare, status: 'held' | 'dead'): Expected => ({ status, platformState: spare.platformState, platformKeyId: spare.platformKeyId });

  /** One bound spare's plan, each write a compare-and-set on the row as read; one that changes no row ends the work on this spare. */
  function apply(spare: Spare, plan: BoundPlan, tally: Tally): void {
    const { keyref, seq } = spare;
    const from = readOf(spare, spare.status === 'dead' ? 'dead' : 'held');
    if (plan.expiresAt !== undefined && !spares.refreshExpiry(keyref, seq, from, plan.expiresAt)) return;
    // A spare that is already dead is read for its expiry and state only: it has no further death, and the proof watch keeps it off.
    if (plan.dies !== undefined && from.status === 'held') {
      if (spares.transition(keyref, seq, from, { status: 'dead', code: plan.dies })) died(spare, plan.dies);
      return;
    }
    if (plan.state !== undefined && !spares.setPlatformState(keyref, seq, from, plan.state)) return;
    if (plan.switchedOn && from.status === 'held') tally.outside.push({ keyref, seq });
  }

  /** Each bound spare in its own guard: one whose write throws is audited and the key's others are still checked. */
  async function checkBound(subject: Subject, listing: SpareListing, tally: Tally): Promise<void> {
    const listed = new Map(listing.keys.map((k) => [k.id, k] as const));
    const holdsInactive = subject.kit.holdsInactive === true;
    for (const spare of [...subject.held, ...subject.dead]) {
      if (stopped) return;
      if (spare.platformKeyId === null) continue;
      const { platformKeyId } = spare;
      await tried(spare.keyref, () => apply(spare, planBound(spare, listed.get(platformKeyId), holdsInactive), tally));
    }
  }

  // --- the rebind -----------------------------------------------------------------------------------------------------------------------

  /** The one listed key the spare's own value fits, read inside `use` so the value never leaves it. */
  async function matchOf(spare: Spare, listing: SpareListing): Promise<ReturnType<typeof uniqueMatch>> {
    const value = lend(spare);
    return value === undefined ? undefined : value.use((bytes) => Promise.resolve(uniqueMatch(listing.keys, Buffer.from(bytes).toString('utf8'))));
  }

  /** KBOX-69 step 6 for a spare held unbound; every leave-unbound case leaves the row as it is. */
  async function rebind(subject: Subject, spare: Spare, listing: SpareListing): Promise<void> {
    const candidate = await matchOf(spare, listing);
    if (candidate === undefined || isReservedName(candidate.name)) return;
    if (!(await noOtherFits(held, subject.head.platform, candidate, spare))) return;
    // The row's recorded state is kept, and the bind lands only while the row still records the state it was read with.
    const bound = spares.rebind(spare.keyref, spare.seq, { platformKeyId: candidate.id, platformState: spare.platformState, expiresAt: candidate.expiresAt, ifState: spare.platformState });
    if (bound === 'bound') deps.audit.append({ action: 'spare.bound', subject: spare.keyref, at: now(), detail: { seq: spare.seq } });
  }

  // --- live spares ----------------------------------------------------------------------------------------------------------------------

  /** One verifier ask with the spare's value; a verifier that throws has not answered (as at KBOX-71 (e)). */
  async function ask(subject: Subject, verifier: Verifier, value: Lent): Promise<Verdict> {
    const { head, info } = subject;
    const chosen = verifier.needsMaster === true ? deps.master(head.platform, info.location, info.scopeItems) : undefined;
    const target = verifyTargetOf(verifier, { platform: head.platform, at: info.location, ...(info.verifyHint === undefined ? {} : { hint: info.verifyHint }) }, chosen?.ok === true ? chosen.value : undefined);
    try {
      return await verifier.verify(value, target);
    } catch {
      return 'unreachable';
    }
  }

  /**
   * A held spare the platform is not holding off: unbound (no status call is ever made on it), or bound, recorded `active`, on an entry that keeps no
   * spare inactive. A bound spare recorded `inactive` or `unknown` is not asked: the verifier would reject it for being switched off.
   */
  const isLive = (spare: Spare, kit: PlatformKit): boolean => spare.status === 'held' && (spare.platformKeyId === null || (spare.platformState === 'active' && kit.holdsInactive !== true));

  async function verifyLive(subject: Subject, tally: Tally): Promise<void> {
    const verifier = verifierFor(subject.kit, kindOfStored(subject.info));
    if (verifier === undefined) return;
    // Read again: the parts above may have bound or killed spares.
    for (const spare of spares.list(subject.head.keyref).filter((s) => isLive(s, subject.kit))) {
      if (stopped) return;
      await tried(spare.keyref, async () => {
        const value = lend(spare);
        if (value === undefined || (await ask(subject, verifier, value)) !== 'rejected') return;
        if (!spares.transition(spare.keyref, spare.seq, readOf(spare, 'held'), { status: 'dead', code: 'verifier_rejected' })) return;
        // The death is counted before its audit row is written: a row that fails to write must not lose the owner's notice.
        tally.verifierDeaths += 1;
        died(spare, 'verifier_rejected');
      });
    }
  }

  // --- one key --------------------------------------------------------------------------------------------------------------------------

  /** The key's pool as this sweep reads it, or undefined when the key has none: gone, not admin, not paste-source, being deleted, or no stored record. */
  function subjectOf(keyref: string, rows: { readonly held: readonly Spare[]; readonly dead: readonly Spare[] }): Subject | undefined {
    const head = deps.store.key(keyref);
    if (head === undefined || head.class !== 'admin' || !isPasteSource(deps, head) || deps.deleting(keyref)) return undefined;
    const info = deps.store.keyInfo(keyref);
    const kit = kitFor(deps, head);
    return info === undefined || kit === undefined ? undefined : { head, info, kit, ...rows };
  }

  /** The listing parts of one key: the entry has `spares` and a unique master, and a listing is asked for only when a part needs it. */
  async function checkListed(subject: Subject, control: SpareControl, listings: Map<string, Promise<SpareListing>>, tally: Tally): Promise<void> {
    const { head, kit } = subject;
    const unbound = subject.held.filter((s) => s.platformKeyId === null);
    const bound = subject.held.length + subject.dead.length - unbound.length;
    // A spare whose binding settle step 4 undid is never rebound: the same match would be made, and undone, again.
    const candidates = unbound.filter((s) => s.bindUndoneAt === null);
    const rebinds = kit.bindsSpares === true && candidates.length > 0;
    if (bound === 0 && !rebinds) return;
    const master = deps.master(head.platform, subject.info.location, subject.info.scopeItems);
    if (!master.ok) return;
    // One listing per platform per sweep. A throw (the master unreadable inside `use`) is this key's failure, as it is for every key waiting on it.
    let asked = listings.get(head.platform);
    if (asked === undefined) {
      asked = control.listAll(master.value);
      listings.set(head.platform, asked);
    }
    const listing = await asked;
    if (!listing.complete) return;
    await checkBound(subject, listing, tally);
    if (!rebinds) return;
    for (const spare of candidates) {
      if (stopped) return;
      await tried(spare.keyref, () => rebind(subject, spare, listing));
    }
  }

  async function checkKey(subject: Subject, listings: Map<string, Promise<SpareListing>>, tally: Tally): Promise<void> {
    const control = subject.kit.spares;
    if (control !== undefined) await tried(subject.head.keyref, () => checkListed(subject, control, listings, tally));
    if (!stopped) await tried(subject.head.keyref, () => verifyLive(subject, tally));
  }

  async function sweep(): Promise<void> {
    const heldRows = spares.inStatus('held');
    const deadRows = spares.inStatus('dead');
    const keyrefs = [...new Set([...heldRows, ...deadRows].map((s) => s.keyref))];
    const listings = new Map<string, Promise<SpareListing>>();
    const tally: Tally = { verifierDeaths: 0, outside: [] };
    for (const keyref of keyrefs) {
      if (stopped) break;
      await tried(keyref, async () => {
        const subject = subjectOf(keyref, { held: heldRows.filter((s) => s.keyref === keyref), dead: deadRows.filter((s) => s.keyref === keyref) });
        if (subject !== undefined) await checkKey(subject, listings, tally);
      });
    }
    // Told once per sweep, each in its own guard: one failing leaves the others.
    if (tally.outside.length > 0) {
      await tried('pool', () => deps.settle.start(tally.outside));
      await tried('pool', () => {
        deps.events.append('box.notice', { code: 'spare_switched_on', text: SPARE_NOTICES.spare_switched_on });
      });
    }
    if (tally.verifierDeaths > 0) {
      await tried('pool', () => {
        deps.events.append('box.notice', { code: 'spare_dead', text: SPARE_NOTICES.spare_dead });
      });
    }
  }

  return {
    run() {
      if (stopped) return Promise.resolve();
      if (current !== undefined) return current;
      const running = sweep().finally(() => {
        current = undefined;
      });
      current = running;
      return running;
    },
    stop() {
      stopped = true;
    },
    async idle() {
      while (current !== undefined) {
        // A sweep's own failure belongs to its caller; waiting for it to end is all this does.
        await current.then(
          () => undefined,
          () => undefined,
        );
      }
    },
  };
}
