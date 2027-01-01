// KBOX-12: the phone paste flow. A paste task is a proposal that sits in the slot of its action (`add_key` or `rotate_key`) and is
// settled by the owner's paste: the passkey assertion and device-key signature over SHA-256("kbox-v1-paste" || pasteId || actionDigest || nonce)
// ARE the approval of that one action. The value is checked (16-byte floor, the key's strict shape, its kind, not a value the box holds, the verifier that applies to the key), stored, and never
// echoed. A task is only in the app: the box sends no link to it. An `add_spares` task (KBOX-69) takes several signed submits of up to
// SPARES_PER_SUBMIT values each, checked one by one (`spare-paste.ts`), and settles `done` on `finished` or when the key's pool is full.
import type { DatabaseSync } from 'node:sqlite';
import type { Audit } from '../ports/audit.ts';
import type { Clock } from '../ports/clock.ts';
import type { EventLog } from '../ports/events.ts';
import type { MetaStore } from '../ports/meta.ts';
import type { Push } from '../ports/push.ts';
import type { Random } from '../ports/random.ts';
import { actionDigest, pasteChallenge } from '../pure/challenge.ts';
import { keyrefOf, matchesShape } from '../pure/class.ts';
import { ApiError, errorBody } from '../pure/errors.ts';
import { shapeOfKey } from '../pure/platform-shape.ts';
import { decideSlot, parseRequester, requesterText, slotOf } from '../pure/slots.ts';
import type { Requester } from '../pure/slots.ts';
import { FIXED, renderPage, titleOf, useSpareLine } from '../pure/words.ts';
import type { Reason } from '../pure/words.ts';
import type { Parsed } from '../pure/schemas.ts';
import { POOL_MAX, SPARES_PER_SUBMIT } from '../pure/spares.ts';
import { parseProof } from './approvers.ts';
import type { Approvers, ProofBytes } from './approvers.ts';
import { file } from './routes-approve.ts';
import { parsedRoute, route } from './http.ts';
import type { Route } from './http.ts';
import { inTransaction } from './db.ts';
import { checkHeld } from './held-values.ts';
import { classOfKey, keyConfigFor, locationOf, newKeyOf } from './new-key.ts';
import type { RotationStore } from './rotation-store.ts';
import type { KeyKind, Verifier } from '../ports/issuer.ts';
import type { KeyClass, KeyLocation, KeyShape } from '../ports/types.ts';
import type { Vault } from '../ports/vault.ts';
import type { OneValueAction, PasteAction } from './new-key.ts';
import { PASTE_FLOOR_BYTES, askVerifier } from './paste-checks.ts';
import type { SparePaste, ValueOutcome } from './spare-paste.ts';
import type { SettleStarter } from './spare-settle.ts';
import type { Orchestrator } from './orchestrator.ts';
import { kindOfStored, kitFor, rotationSourceOf, storedPlacement, usableSpares, verifierFor } from './rotation-ports.ts';
import type { PlatformKit, PlatformSource, SparePool } from './rotation-ports.ts';

export const PASTE_TTL_MS = 14 * 24 * 3600_000;
const VALUE_LIMIT = 4096;
/** A hint name is at most 32 characters (KBOX-23); a longer one is not a request this route understands. */
const VERIFY_HINT_LIMIT = 64;

/** The sentence that asks for the paste; the fixed rule on every paste page is `FIXED.pasteWhere`. */
export const PASTE_ASK = 'Create the key on your phone, at the platform, then paste it here.';

interface TaskRow {
  readonly paste_id: string;
  readonly slot: string;
  readonly action_json: string;
  readonly digest_hex: string;
  readonly revision: number;
  readonly requester: string;
  readonly reason_json: string | null;
  readonly opened_at: number;
  readonly expires_at: number;
}

export interface PasteDeps {
  readonly db: DatabaseSync;
  readonly approvers: Approvers;
  readonly clock: Clock;
  readonly random: Random;
  readonly audit: Audit;
  readonly events: EventLog;
  readonly push: Push;
  readonly meta: MetaStore;
  readonly source: PlatformSource;
  readonly orchestrator: Orchestrator;
  /** Whether a reference is taken, and a stored key's location (KBOX-57). */
  readonly store: Pick<RotationStore, 'key' | 'keyExists' | 'keyInfo' | 'keys' | 'gens'>;
  /** The duplicate check reads every held generation (revision 8). */
  readonly vault: Pick<Vault, 'lend' | 'generations'>;
  /** A fixed code for the journal when a held value cannot be read; never a value. */
  readonly journal?: (code: string) => void;
  /** KBOX-69: the checks of a spare submit, value by value. */
  readonly spares: SparePaste;
  /** KBOX-71: the keys' spares: a pending rotate_key task offers a usable one in place of the paste. */
  readonly pool: SparePool;
  /** KBOX-72: a submit that held a value asks for the settle job through this and never waits for it: the request makes no status call. */
  readonly settle: SettleStarter;
}

/** KBOX-69: one spare submit's values, or the owner's `finished`. */
export type SpareSubmit = { readonly values: readonly string[] } | { readonly finished: true };

/** KBOX-69: each value's outcome by its index in the submit, and how many spares the task has held so far. Never a value or a prefix. */
export interface SpareAnswer {
  readonly results: readonly ({ readonly index: number } & ValueOutcome)[];
  readonly held_total: number;
}

export interface PasteView {
  readonly paste_id: string;
  readonly revision: number;
  readonly title: string;
  readonly lines: readonly string[];
  /** The adapter's own page for making the key. Never from mission control. */
  readonly platform_link?: string;
  /** The entry's verify hints for the paste page's choice (KBOX-40); absent for an entry with none. */
  readonly verify_hints?: readonly string[];
  /** The hint stored with the key, preselected on a rotation. */
  readonly verify_hint?: string;
  /** KBOX-69: an `add_spares` task takes up to this many values per submit; absent on a one-value task. */
  readonly values_max?: number;
  /** KBOX-71: a rotate_key task whose key now holds usable spares: how many; the page may then submit `{use_spare: true}`. Absent: none. */
  readonly spares_usable?: number;
  readonly phrase: string;
  readonly digest_b64: string;
  readonly nonce_b64: string;
  readonly expires_at: number;
}

export interface Paste {
  /** Opens a task, replaces the pending one of the same requester, or (the box) takes the slot over. `slot_taken` for another token. */
  open(input: { readonly action: PasteAction; readonly requester: Requester; readonly reason?: Reason }): { readonly paste_id: string; readonly revision: number; readonly slot: string; readonly replaced: boolean };
  /** For `GET /p/<id>`: needs a view session; shows the viewer's own phrase. */
  view(id: string, cookie: string | undefined): PasteView;
  /** Whether a task waits in this slot (the scheduler opens none beside it). */
  hasPending(slot: string): boolean;
  /** KBOX-62: expires every pending task naming the key (a rotation by paste of a key being deleted), each as its own expiry writes it. */
  expireNaming(keyref: string): void;
  /**
   * When the box's latest task in this slot expired unanswered (KBOX-52): its own expiry time, the only time a task records for it. undefined
   * when that task is pending or was settled, or there is none; a token's task (a manual "replace now") never counts. A paste has no refusal.
   */
  lastExpiredAt(slot: string): number | undefined;
  /**
   * KBOX-73: when the box itself last opened a task in this slot, whatever became of it (pending, settled or expired); undefined when it never did.
   * A token's task never counts.
   */
  lastBoxOpenedAt(slot: string): number | undefined;
  /** The pending tasks of the app's queue. */
  pending(cookie: string | undefined): readonly { readonly paste_id: string; readonly title: string }[];
  /** For `POST /p/<id>`: the paste with its proof, and the verify hint the owner chose (KBOX-40; not covered by the proof). */
  submit(id: string, cookie: string | undefined, value: string, proof: ProofBytes, verifyHint?: string): Promise<{ readonly keyref: string }>;
  /**
   * KBOX-69, for `POST /p/<id>` on an `add_spares` task: the values (or `finished`) with their proof. The task stays pending unless it is
   * finished or a held value filled the pool.
   */
  submitSpares(id: string, cookie: string | undefined, body: SpareSubmit, proof: ProofBytes): Promise<SpareAnswer>;
  /**
   * KBOX-71, for `POST /p/<id>` on a rotate_key task: `{use_spare: true}` with its proof, the same challenge over the same action, is the
   * approval; the task settles by starting a run of origin `spare`. No usable spare by now: `rejected` `pool_empty` and the task stays pending.
   */
  useSpare(id: string, cookie: string | undefined, proof: ProofBytes): Promise<{ readonly keyref: string }>;
}

const rejected = (code: string): ApiError => new ApiError('rejected', code);
const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
/** The names-only code an error carries: its detail's code, else its own. */
const namesOf = (error: ApiError): string => (error.detail !== undefined && 'code' in error.detail ? error.detail.code : error.code);

export function createPaste(deps: PasteDeps): Paste {
  const { db } = deps;
  const now = (): number => deps.clock.now();
  const row = (id: string): TaskRow | undefined => db.prepare("SELECT * FROM paste_tasks WHERE paste_id = ? AND status = 'pending'").get(id) as TaskRow | undefined;
  const actionOf = (r: TaskRow): PasteAction => JSON.parse(r.action_json) as PasteAction;

  const expire = (stale: readonly { readonly paste_id: string }[]): void => {
    for (const { paste_id } of stale) {
      inTransaction(db, () => void db.prepare("UPDATE paste_tasks SET status = 'expired' WHERE paste_id = ?").run(paste_id));
      deps.events.append('approval.decided', { approval_id: paste_id, decision: 'expired' });
    }
  };
  const sweep = (): void => {
    expire(db.prepare("SELECT paste_id FROM paste_tasks WHERE status = 'pending' AND expires_at <= ?").all(now()) as unknown as { paste_id: string }[]);
  };
  const viewer = (cookie: string | undefined): string => {
    const id = deps.approvers.viewer(cookie);
    if (id === undefined) throw new ApiError('unauthorized', 'view_session_needed');
    return id;
  };
  const pending = (id: string): TaskRow => {
    sweep();
    const r = row(id);
    if (r === undefined) throw new ApiError('not_found');
    return r;
  };
  /** Settles a task only while it is `pending`; true for the one call that changed it, which alone records the settle (overlapping submits cannot settle twice). */
  const settle = (id: string, status: 'done' | 'failed'): boolean =>
    inTransaction(db, () => db.prepare("UPDATE paste_tasks SET status = ? WHERE paste_id = ? AND status = 'pending'").run(status, id).changes > 0);
  /** KBOX-12: the proof over this task's challenge, its nonce spent whatever follows; the approver who signed, else `forbidden`. */
  const proven = (r: TaskRow, proof: ProofBytes): string => {
    const digest = Uint8Array.from(Buffer.from(r.digest_hex, 'hex'));
    const verdict = deps.approvers.check({ kind: 'decide', approvalId: r.paste_id, revision: r.revision }, (nonce) => pasteChallenge(r.paste_id, digest, nonce), proof);
    if (!verdict.ok) throw new ApiError('forbidden', 'proof_refused');
    return verdict.approverId;
  };
  /** KBOX-69: an `add_spares` task settles `done` with its one `approval.decided` event (the submit already recorded the approver's decision). */
  const settleSpares = (id: string): void => {
    if (!settle(id, 'done')) return;
    deps.events.append('approval.decided', { approval_id: id, decision: 'approved' });
    deps.events.append('approval.executed', { approval_id: id, result: 'done', reason_code: 'ok' });
    deps.audit.append({ action: 'approval.executed', subject: id, at: now(), detail: { result: 'done', reason_code: 'ok' } });
  };
  /** KBOX-50: each spare submit's records: what it held and refused, under the keyref, and the approver's decision under the task. */
  const recordSpares = (id: string, keyref: string, approverId: string, results: readonly ValueOutcome[]): void => {
    const heldNow = results.filter((x) => x.outcome === 'held').length;
    deps.audit.append({ action: 'spares.pasted', subject: keyref, at: now(), detail: { paste_id: id, held: heldNow, refused: results.length - heldNow } });
    deps.audit.append({ action: 'approval.decided', subject: id, at: now(), actor: approverId, detail: { decision: 'approved' } });
  };

  /** The task can no longer be settled by a paste (no retry can change that): it is settled failed with the names-only code, and the paste is refused. */
  const refuse = (id: string, error: ApiError, code: string): never => {
    if (settle(id, 'failed')) {
      deps.events.append('approval.executed', { approval_id: id, result: 'failed', reason_code: code });
      deps.audit.append({ action: 'approval.executed', subject: id, at: now(), detail: { result: 'failed', reason_code: code } });
    }
    throw error;
  };
  /** The task's key reference exists: `conflict` `key_exists`. */
  const refuseTaken = (id: string): never => refuse(id, new ApiError('conflict', 'key_exists'), 'key_exists');
  /** The stored key's location no longer passes its entry (KBOX-57): `rejected` with the refusal code, before the verifier is asked. */
  const refuseUnplaced = (id: string, keyref: string): void => {
    const head = deps.store.key(keyref);
    const info = deps.store.keyInfo(keyref);
    const placed = head === undefined || info === undefined ? 'ok' : storedPlacement(deps.source, head, info);
    if (placed !== 'ok') refuse(id, rejected(placed), placed);
  };

  /** The platform a task's key is on: the action's for a new key, the stored key's for a rotation ('' for a key no longer stored). */
  const platformOf = (action: PasteAction): string =>
    action.kind === 'add_key' ? action.platform : (deps.meta.snapshot().keys.find((k) => k.keyref === action.keyref)?.platform ?? '');
  /** The adapters a task is judged with: its platform's for a new key, the stored key's own kit for a rotation (KBOX-55). */
  const kitOfTask = (action: PasteAction): PlatformKit | undefined =>
    action.kind === 'add_key' ? deps.source.platform(action.platform) : kitFor(deps.source, { platform: platformOf(action), keyref: action.keyref });
  /** The key a task is for, as KBOX-58 judges it: the action's scope and location for a new key, the stored ones for a rotation. */
  const kindOf = (action: PasteAction): KeyKind =>
    action.kind === 'add_key' ? { scopeItems: action.scope.items, at: locationOf(action) } : kindOfStored(deps.store.keyInfo(action.keyref));
  /** KBOX-58: no verifier of the platform applies to the task's key, so no paste can ever settle it: the task fails `no_verifier`. */
  const refuseUnverifiable = (id: string, verifier: Verifier | undefined): Verifier => verifier ?? refuse(id, rejected('no_verifier'), 'no_verifier');

  /** The class the task's key has (revision 8, kind check): the stored key's for a rotation, `classOfKey` over the action for a new key. */
  const classOfTask = (action: OneValueAction): KeyClass | undefined => {
    if (action.kind === 'rotate_key') return deps.store.key(action.keyref)?.class;
    return classOfKey(keyConfigFor(deps.source, action.platform).classify, action.scope.items, locationOf(action), action.mark_admin === true ? 'admin' : undefined);
  };

  /** Revision 8, duplicate: the value is not one the vault holds for any key of the platform. `unreadable` refuses `cannot_compare`. */
  async function refuseHeld(platform: string, value: string, rotating: string | undefined): Promise<void> {
    const bytes = Uint8Array.from(Buffer.from(value, 'utf8'));
    try {
      const held = await checkHeld({ store: deps.store, vault: deps.vault, ...(deps.journal === undefined ? {} : { journal: deps.journal }) }, { platform, value: bytes, ...(rotating === undefined ? {} : { rotating }) });
      if (held === 'duplicate') throw rejected('duplicate');
      if (held === 'unreadable') throw rejected('cannot_compare');
    } finally {
      bytes.fill(0);
    }
  }

  /** The value checks of KBOX-12, in order: the floor, the key's strict shape, kind, duplicate, the verifier that applies to the key. Names only. */
  async function checkValue(target: { readonly platform: string; readonly at: KeyLocation; readonly hint: string | undefined; readonly klass: KeyClass | undefined; readonly rotating: string | undefined }, value: string, shape: KeyShape, verifier: Verifier, kind: KeyKind, kit: PlatformKit): Promise<void> {
    const { platform, at, hint } = target;
    if (Buffer.byteLength(value, 'utf8') < PASTE_FLOOR_BYTES) throw rejected('too_short');
    if (!matchesShape(shape, value)) throw rejected('bad_shape');
    if (kit.valueIsMaster !== undefined && target.klass !== undefined && kit.valueIsMaster(value) !== (target.klass === 'master')) throw rejected('wrong_kind');
    await refuseHeld(platform, value, target.rotating);
    const verdict = await askVerifier(deps.source, verifier, { platform, at, hint, kind }, value);
    if (verdict !== 'ok') throw rejected(verdict === 'rejected' ? 'verifier_rejected' : 'verifier_unreachable');
  }

  /** KBOX-71: how many usable spares a rotate_key task's key holds while its source is `spare`; 0 for any other task. */
  const sparesFor = (action: PasteAction): number => {
    const head = action.kind === 'rotate_key' ? deps.store.key(action.keyref) : undefined;
    return head === undefined || rotationSourceOf(deps.source, deps.pool, head, now()) !== 'spare' ? 0 : usableSpares(deps.pool, head, now());
  };

  /**
   * The paste with its assertion is the approval of this one action (decided here): it is recorded like any approval, and settled only once
   * the action executed, so a failed execution never spends it.
   */
  const approved = (id: string, approverId: string): void => {
    settle(id, 'done');
    deps.events.append('approval.decided', { approval_id: id, decision: 'approved' });
    deps.audit.append({ action: 'approval.decided', subject: id, at: now(), actor: approverId, detail: { decision: 'approved' } });
    deps.events.append('approval.executed', { approval_id: id, result: 'done', reason_code: 'ok' });
    deps.audit.append({ action: 'approval.executed', subject: id, at: now(), detail: { result: 'done', reason_code: 'ok' } });
  };
  /** The task stays pending for a retry (a fresh page gives a fresh nonce); the attempt is audited by its names-only reason. */
  const notExecuted = (id: string, error: unknown): void => {
    const code = error instanceof ApiError ? namesOf(error) : 'failed';
    deps.audit.append({ action: 'approval.executed', subject: id, at: now(), detail: { result: 'failed', reason_code: code } });
  };

  /** `chosen` is the hint this paste carried (stored with the key); a paste without one leaves the stored choice as it is. */
  async function execute(action: OneValueAction, bytes: Uint8Array, chosen: string | undefined): Promise<string> {
    const verifyHint = chosen === undefined ? {} : { verifyHint: chosen };
    if (action.kind === 'rotate_key') {
      deps.orchestrator.start({ keyref: action.keyref, origin: 'paste', value: bytes, ...verifyHint });
      return action.keyref;
    }
    const key = { ...newKeyOf(action, deps.source), ...verifyHint };
    const created = await deps.orchestrator.create(key, bytes);
    // KBOX-34: the machine the action names is granted, as the approval path does it: the paste over that action is its approval.
    if (action.label !== undefined) deps.meta.putGrant(key.keyref, action.label);
    if (created.status !== 'works') throw rejected('check_failed');
    return key.keyref;
  }

  return {
    open({ action, requester, reason }) {
      sweep();
      const slot = slotOf(action);
      const held = db.prepare("SELECT * FROM paste_tasks WHERE slot = ? AND status = 'pending'").get(slot) as TaskRow | undefined;
      const decision = decideSlot(held === undefined ? undefined : (parseRequester(held.requester) ?? { kind: 'box' }), requester);
      if (decision === 'taken' && held !== undefined) throw new ApiError('slot_taken', { pending_approval_id: held.paste_id });
      const digest = Buffer.from(actionDigest(action)).toString('hex');
      const title = titleOf(action);
      const at = now();
      const reasonJson = reason === undefined ? null : JSON.stringify(reason);
      const out = inTransaction(db, () => {
        if (held === undefined || decision === 'open') {
          const id = `apr_${b64u(deps.random.bytes(12))}`;
          db.prepare('INSERT INTO paste_tasks (paste_id, slot, action_json, digest_hex, revision, requester, reason_json, opened_at, expires_at) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)').run(
            id,
            slot,
            JSON.stringify(action),
            digest,
            requesterText(requester),
            reasonJson,
            at,
            at + PASTE_TTL_MS,
          );
          return { id, revision: 1 };
        }
        const revision = held.revision + 1;
        db.prepare('UPDATE paste_tasks SET action_json = ?, digest_hex = ?, revision = ?, requester = ?, reason_json = ? WHERE paste_id = ?').run(JSON.stringify(action), digest, revision, requesterText(requester), reasonJson, held.paste_id);
        return { id: held.paste_id, revision };
      });
      deps.events.append('approval.opened', { approval_id: out.id, approval_kind: action.kind, title, slot, revision: out.revision });
      deps.audit.append({ action: 'approval.proposed', subject: out.id, at, detail: { kind: action.kind, slot, revision: out.revision, decision: decision === 'taken' ? 'open' : decision } });
      if (decision === 'open') deps.push.send({ title, kind: action.kind });
      return { paste_id: out.id, revision: out.revision, slot, replaced: decision !== 'open' };
    },

    view(id, cookie) {
      const approverId = viewer(cookie);
      const r = pending(id);
      const action = actionOf(r);
      const requester = parseRequester(r.requester) ?? { kind: 'box' as const };
      const reason = r.reason_json === null ? undefined : (JSON.parse(r.reason_json) as Reason);
      const coverage = action.kind === 'rotate_key' ? deps.meta.coverageOf(action.keyref) : undefined;
      const spares = action.kind === 'add_spares';
      const sparesHeld = spares ? { sparesHeld: deps.spares.heldBy(action.keyref, id) } : {};
      const page = renderPage(action, { requester, ...(reason === undefined ? {} : { reason }), ...(coverage === undefined ? {} : { coverage }), ...sparesHeld });
      const kit = kitOfTask(action);
      const link = kit?.keyPageUrl;
      // KBOX-40, KBOX-58: a hint is a choice of the verifier's calls, so it is offered only where a verifier applies to the task's key. A spare
      // is checked with the key's stored hint, so its page offers none (KBOX-69).
      const hints = spares || verifierFor(kit, kindOf(action)) === undefined ? [] : (kit?.verifyHints ?? []);
      const stored = action.kind === 'rotate_key' ? deps.store.keyInfo(action.keyref)?.verifyHint : undefined;
      const nonce = deps.approvers.nonce({ kind: 'decide', approvalId: id, revision: r.revision });
      // KBOX-71: spares pasted while the task waited can stand in for the paste.
      const usable = sparesFor(action);
      return {
        paste_id: id,
        revision: r.revision,
        title: page.title,
        lines: [...page.lines, ...(spares ? [] : [PASTE_ASK]), ...(usable === 0 ? [] : [useSpareLine(usable)]), FIXED.pasteWhere],
        ...(link === undefined ? {} : { platform_link: link }),
        ...(hints.length === 0 ? {} : { verify_hints: hints }),
        ...(hints.length === 0 || stored === undefined ? {} : { verify_hint: stored }),
        ...(spares ? { values_max: SPARES_PER_SUBMIT } : {}),
        ...(usable === 0 ? {} : { spares_usable: usable }),
        phrase: deps.approvers.phraseOf(approverId) ?? '',
        digest_b64: Buffer.from(r.digest_hex, 'hex').toString('base64url'),
        nonce_b64: b64u(nonce),
        expires_at: r.expires_at,
      };
    },

    expireNaming(keyref) {
      const pending = db.prepare("SELECT * FROM paste_tasks WHERE status = 'pending'").all() as unknown as TaskRow[];
      expire(pending.filter((r) => { const action = actionOf(r); return action.kind !== 'add_key' && action.keyref === keyref; }));
    },

    hasPending(slot) {
      sweep();
      return db.prepare("SELECT 1 AS one FROM paste_tasks WHERE slot = ? AND status = 'pending'").get(slot) !== undefined;
    },

    lastExpiredAt(slot) {
      sweep();
      const latest = db.prepare("SELECT status, expires_at FROM paste_tasks WHERE slot = ? AND requester = 'box' ORDER BY opened_at DESC, rowid DESC LIMIT 1").get(slot) as { status: string; expires_at: number } | undefined;
      return latest?.status === 'expired' ? latest.expires_at : undefined;
    },

    lastBoxOpenedAt(slot) {
      return (db.prepare("SELECT opened_at FROM paste_tasks WHERE slot = ? AND requester = 'box' ORDER BY opened_at DESC, rowid DESC LIMIT 1").get(slot) as { opened_at: number } | undefined)?.opened_at;
    },

    pending(cookie) {
      viewer(cookie);
      sweep();
      return (db.prepare("SELECT paste_id, action_json FROM paste_tasks WHERE status = 'pending' ORDER BY opened_at, paste_id").all() as unknown as { paste_id: string; action_json: string }[]).map((r) => ({
        paste_id: r.paste_id,
        title: titleOf(JSON.parse(r.action_json) as PasteAction),
      }));
    },

    async submit(id, cookie, value, proof, verifyHint) {
      viewer(cookie);
      const r = pending(id);
      const task = actionOf(r);
      // KBOX-69: one value does not settle a spare task; refused before the proof spends its nonce.
      if (task.kind === 'add_spares') throw new ApiError('bad_request');
      const action: OneValueAction = task;
      const approverId = proven(r, proof);
      const platform = platformOf(action);
      const kit = kitOfTask(action);
      // KBOX-40: a hint outside the entry's list is refused before anything is stored, and the task stays for the retry.
      if (verifyHint !== undefined && !(kit?.verifyHints ?? []).includes(verifyHint)) throw rejected('bad_verify_hint');
      // KBOX-57: a reference taken while the task waited settles it failed, before the verifier sees the value; a key elsewhere is a new key.
      if (action.kind === 'add_key' && deps.store.keyExists(keyrefOf(action.platform, action.projects, action.name))) refuseTaken(id);
      // KBOX-57: a stored location the entry now refuses fails the task with that code, so the value never reaches the verifier.
      if (action.kind === 'rotate_key') refuseUnplaced(id, action.keyref);
      const at = action.kind === 'add_key' ? locationOf(action) : (deps.store.keyInfo(action.keyref)?.location ?? {});
      const kind = kindOf(action);
      const shape = shapeOfKey(kit, kind);
      if (kit === undefined || shape === undefined) throw rejected('unknown_platform');
      // KBOX-58: before the value is checked, a verifier must apply to the key; none fails the task and stores nothing.
      const verifier = refuseUnverifiable(id, verifierFor(kit, kind));
      // The verifier is told this paste's hint, else the one stored with the key (a rotation without a new choice).
      const stored = action.kind === 'rotate_key' ? deps.store.keyInfo(action.keyref)?.verifyHint : undefined;
      await checkValue({ platform, at, hint: verifyHint ?? stored, klass: classOfTask(action), rotating: action.kind === 'rotate_key' ? action.keyref : undefined }, value, shape, verifier, kind, kit);
      const bytes = Uint8Array.from(Buffer.from(value, 'utf8'));
      try {
        const keyref = await execute(action, bytes, verifyHint);
        approved(id, approverId);
        return { keyref };
      } catch (error) {
        notExecuted(id, error);
        throw error;
      } finally {
        bytes.fill(0);
      }
    },

    useSpare(id, cookie, proof) {
      viewer(cookie);
      const r = pending(id);
      const action = actionOf(r);
      // Only a rotation can take a spare; refused before the proof spends its nonce.
      if (action.kind !== 'rotate_key') return Promise.reject(new ApiError('bad_request'));
      const approverId = proven(r, proof);
      // KBOX-57: a stored location the entry now refuses fails the task with that code, as a paste does.
      refuseUnplaced(id, action.keyref);
      try {
        // `start` refuses `pool_empty` when the key has no usable spare by now: the task stays pending for a paste.
        deps.orchestrator.start({ keyref: action.keyref, origin: 'spare' });
      } catch (error) {
        notExecuted(id, error);
        throw error;
      }
      approved(id, approverId);
      return Promise.resolve({ keyref: action.keyref });
    },

    async submitSpares(id, cookie, body, proof) {
      viewer(cookie);
      const r = pending(id);
      const action = actionOf(r);
      // Values settle only a spare task; refused before the proof spends its nonce.
      if (action.kind !== 'add_spares') throw new ApiError('bad_request');
      const { keyref } = action;
      const approverId = proven(r, proof);
      // KBOX-69: after the proof and before any value, the key gone or being deleted settles the task failed and stores nothing.
      const whole = deps.spares.submitRefusal(keyref);
      if (whole !== undefined) refuse(id, whole, namesOf(whole));
      if ('finished' in body) {
        deps.audit.append({ action: 'approval.decided', subject: id, at: now(), actor: approverId, detail: { decision: 'approved' } });
        settleSpares(id);
        return { results: [], held_total: deps.spares.heldBy(keyref, id) };
      }
      const results: ({ readonly index: number } & ValueOutcome)[] = [];
      /** What the submit did, recorded whether it ran to its end or a step failure ended it: its audits, and `done` when what it held filled the pool. */
      const close = (): void => {
        if (results.length > 0) recordSpares(id, keyref, approverId, results);
        // A submit that holds a value leaves the task pending (the owner may paste more) until the pool is full; one that holds none changes nothing.
        if (results.some((x) => x.outcome === 'held')) {
          deps.settle.start();
          if (deps.spares.inPool(keyref) >= POOL_MAX) settleSpares(id);
        }
      };
      try {
        for (const [index, value] of body.values.entries()) results.push({ index, ...(await deps.spares.check(keyref, id, value, body.values.slice(0, index))) });
      } catch (error) {
        // The failure is never a value's outcome: what was held stays held and is recorded, then the failure goes out. A verifier gone mid-submit
        // can settle nothing any more, so it fails the task as a one-value paste does.
        close();
        if (error instanceof ApiError && namesOf(error) === 'no_verifier') refuse(id, error, 'no_verifier');
        throw error;
      }
      close();
      return { results, held_total: deps.spares.heldBy(keyref, id) };
    },
  };
}

// --- the routes ------------------------------------------------------------------------------------------------------

interface PasteBody {
  readonly value: string;
  readonly proof: ProofBytes;
  /** The read call the owner chose to verify with (KBOX-40); checked against the entry's list when the paste is settled. */
  readonly verifyHint?: string;
}

/** KBOX-69: `{values: string[1..SPARES_PER_SUBMIT], proof}` or `{finished: true, proof}`, closed; no verify hint (the key's stored one is used). */
interface SpareBody {
  readonly submit: SpareSubmit;
  readonly proof: ProofBytes;
}

/**
 * The three bodies of `POST /p/<id>`: one value (KBOX-12), a spare submit (KBOX-69), or `{use_spare: true, proof}` (KBOX-71). Which one the
 * task takes is the flow's question.
 */
type PostBody = ({ readonly kind: 'one' } & PasteBody) | ({ readonly kind: 'spares' } & SpareBody) | { readonly kind: 'use_spare'; readonly proof: ProofBytes };

const isMembers = (raw: unknown): raw is Record<string, unknown> => typeof raw === 'object' && raw !== null && !Array.isArray(raw);

function parsePasteBody(raw: unknown): Parsed<PasteBody> {
  if (!isMembers(raw)) return { ok: false };
  const members = raw;
  const keys = Object.keys(members);
  const value = members['value'];
  const hint = members['verify_hint'];
  const hinted = hint !== undefined;
  if (keys.length !== (hinted ? 3 : 2) || typeof value !== 'string' || value.length > VALUE_LIMIT) return { ok: false };
  if (hinted && (typeof hint !== 'string' || hint.length > VERIFY_HINT_LIMIT)) return { ok: false };
  const proof = parseProof(members['proof']);
  return proof.ok ? { ok: true, value: { value, proof: proof.value, ...(typeof hint === 'string' ? { verifyHint: hint } : {}) } } : { ok: false };
}

function parseSpareBody(raw: Record<string, unknown>): Parsed<SpareBody> {
  const keys = Object.keys(raw);
  if (keys.length !== 2 || !keys.includes('proof')) return { ok: false };
  const proof = parseProof(raw['proof']);
  if (!proof.ok) return { ok: false };
  if (raw['finished'] === true) return { ok: true, value: { submit: { finished: true }, proof: proof.value } };
  const values = raw['values'];
  const fits = Array.isArray(values) && values.length >= 1 && values.length <= SPARES_PER_SUBMIT && values.every((v) => typeof v === 'string' && v.length <= VALUE_LIMIT);
  return fits ? { ok: true, value: { submit: { values: values as string[] }, proof: proof.value } } : { ok: false };
}

/** KBOX-71: `{use_spare: true, proof}`, closed: no value and no verify hint. */
function parseUseSpare(raw: Record<string, unknown>): Parsed<PostBody> {
  const keys = Object.keys(raw);
  if (keys.length !== 2 || raw['use_spare'] !== true) return { ok: false };
  const proof = parseProof(raw['proof']);
  return proof.ok ? { ok: true, value: { kind: 'use_spare', proof: proof.value } } : { ok: false };
}

function parsePostBody(raw: unknown): Parsed<PostBody> {
  if (!isMembers(raw)) return { ok: false };
  if (Object.hasOwn(raw, 'use_spare')) return parseUseSpare(raw);
  if (Object.hasOwn(raw, 'values') || Object.hasOwn(raw, 'finished')) {
    const spares = parseSpareBody(raw);
    return spares.ok ? { ok: true, value: { kind: 'spares', ...spares.value } } : spares;
  }
  const one = parsePasteBody(raw);
  return one.ok ? { ok: true, value: { kind: 'one', ...one.value } } : one;
}

/** KBOX-69: 200 with the results when the submit held a value; else 422 `rejected` carrying the same results (the fields are kept). */
const spareReply = (answer: SpareAnswer, submit: SpareSubmit): { readonly status: number; readonly json: unknown } =>
  'values' in submit && !answer.results.some((x) => x.outcome === 'held') ? { status: 422, json: { ...errorBody('rejected'), results: answer.results } } : { status: 200, json: answer };

export function pasteRoutes(paste: Paste): Route[] {
  return [
    route({ method: 'GET', path: '/p/:id', surface: 'phone', handle: ({ params, cookie }) => ({ json: paste.view(params['id'] ?? '', cookie) }) }),
    route({ method: 'GET', path: '/app/pastes', surface: 'phone', handle: ({ cookie }) => ({ json: { pastes: paste.pending(cookie) } }) }),
    parsedRoute({
      method: 'POST',
      path: '/p/:id',
      surface: 'phone',
      parse: parsePostBody,
      handle: async ({ params, cookie, body }) => {
        const id = params['id'] ?? '';
        if (body.kind === 'spares') return spareReply(await paste.submitSpares(id, cookie, body.submit, body.proof), body.submit);
        if (body.kind === 'use_spare') return { status: 201, json: { status: 'started', ...(await paste.useSpare(id, cookie, body.proof)) } };
        return { status: 201, json: { status: 'stored', ...(await paste.submit(id, cookie, body.value, body.proof, body.verifyHint)) } };
      },
    }),
    route({ method: 'GET', path: '/paste.html', surface: 'phone', handle: () => file('paste.html', 'text/html; charset=utf-8') }),
    route({ method: 'GET', path: '/paste.js', surface: 'phone', handle: () => file('paste.js', 'text/javascript; charset=utf-8') }),
  ];
}

