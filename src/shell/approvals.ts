// KBOX-7, KBOX-8, KBOX-9, KBOX-53: proposals, slots, the page words, decisions and execution. A proposal is stored as typed
// data with its digest; the phone signs `approvalChallenge(id, stored digest, nonce)` where the nonce names the approval and
// its revision, so an assertion for one action, one revision or one render can approve nothing else. An approval executes
// by its stored id and stored action, never from a client body.
import type { DatabaseSync } from 'node:sqlite';
import type { Audit } from '../ports/audit.ts';
import type { Clock } from '../ports/clock.ts';
import type { EventSignal } from '../ports/events.ts';
import type { MetaStore } from '../ports/meta.ts';
import type { Push } from '../ports/push.ts';
import type { Random } from '../ports/random.ts';
import type { ApprovalProof } from '../ports/trust.ts';
import { parseAction } from '../pure/actions.ts';
import type { Action, ActionKind } from '../pure/actions.ts';
import { actionDigest, approvalChallenge, denialChallenge } from '../pure/challenge.ts';
import { ApiError } from '../pure/errors.ts';
import { PROPOSAL_TTL_MS, decideSlot, parseRequester, pushOnOpen, requesterText, slotOf } from '../pure/slots.ts';
import type { Requester, SlotDecision } from '../pure/slots.ts';
import { renderPage, titleOf } from '../pure/words.ts';
import type { Fingerprint } from '../pure/words.ts';
import type { PageContext, Reason, UpdateChanges } from '../pure/words.ts';
import { inTransaction } from './db.ts';
import { insertEvent } from './events.ts';
import type { Approvers, ProofBytes } from './approvers.ts';

/** Kinds whose approval proof is kept with the approval, because root verifies it again itself (KBOX-6, KBOX-9). */
const PROOF_KEPT: readonly ActionKind[] = ['install_update', 'approver_add', 'approver_remove'];

export type ExecuteResult = { readonly result: 'done' } | { readonly result: 'failed'; readonly reason: string } | { readonly result: 'waiting' };

/** Runs an approved action. Other units add theirs (rotation, update, Vercel); a kind with none is recorded `failed: no_executor`. */
export type Executor = (approval: StoredApproval) => Promise<ExecuteResult>;

export interface StoredApproval {
  readonly approvalId: string;
  readonly revision: number;
  readonly action: Action;
  readonly requester: Requester;
  readonly proof: ApprovalProof | undefined;
}

export interface ApprovalsDeps {
  readonly db: DatabaseSync;
  readonly hub: EventSignal;
  readonly clock: Clock;
  readonly random: Random;
  readonly audit: Audit;
  readonly push: Push;
  readonly meta: MetaStore;
  readonly approvers: Approvers;
  /** Proposal-time checks that need a platform's profile (a `mustDeny` match, an operation the profile does not declare). */
  readonly vet: (action: Action) => 'ok' | 'rejected';
  readonly executors: Partial<Readonly<Record<ActionKind, Executor>>>;
  /** What an install_update changes against the running release, for its page (KBOX-6); the update unit counts it. */
  readonly updateChanges?: (action: Extract<Action, { readonly kind: 'install_update' }>) => UpdateChanges | undefined;
  /** What a page needs of the box's state that the action does not say (KBOX-60: where a demote lands, whether apps hold a key). */
  readonly pageFacts?: (action: Action) => Pick<PageContext, 'fallsTo' | 'runtimeDestination' | 'deletion' | 'sparesUsable'>;
}

export interface Proposed {
  readonly approval_id: string;
  readonly status: 'pending';
  readonly slot: string;
  readonly revision: number;
  readonly replaced: boolean;
}

export interface QueueItem {
  readonly approval_id: string;
  readonly revision: number;
  readonly kind: ActionKind;
  readonly title: string;
  readonly lines: readonly string[];
  /** approver_add: the words to compare, apart from the sentence that names them. */
  readonly fingerprint?: Fingerprint;
  readonly digest_b64: string;
  readonly nonce_b64: string;
  readonly expires_at: number;
}

export type DecideOutcome = { readonly decision: 'approved'; readonly execution: ExecuteResult } | { readonly decision: 'denied' };

export interface Approvals {
  propose(input: { readonly action: Action; readonly requester: Requester; readonly reason?: Reason }): Proposed;
  /** The pending approvals, each rendered with a fresh nonce. Viewing the queue marks the coalesced enrol push seen. */
  queue(): readonly QueueItem[];
  /** The titles of pending requests a later release opened, which this one cannot read: the phone names them, without buttons. */
  unreadable(): readonly { readonly title: string }[];
  decide(approvalId: string, decision: 'approve' | 'deny', proof: ProofBytes): Promise<DecideOutcome>;
  /** The status of the enrol proposal or machine for a token hash; undefined when the box knows nothing of it. */
  enrolStatus(tokenSha256: string): 'pending' | 'approved' | 'denied' | 'expired' | undefined;
  /** The proof kept with an approved install_update, approver_add or approver_remove. */
  storedProof(approvalId: string): ApprovalProof | undefined;
  /** Approved actions of one kind whose execution has no result yet (an install root has not answered), oldest first. */
  waiting(kind: ActionKind): readonly { readonly approvalId: string; readonly action: Action; readonly decidedAt: number }[];
  /** Proposals of one kind that wait for the owner. */
  pending(kind: ActionKind): readonly { readonly approvalId: string; readonly action: Action }[];
  /** Marks a waiting execution (an install root has answered) finished. */
  executed(approvalId: string, result: 'done' | 'failed', reason: string): void;
  /**
   * KBOX-60 F3: every approval that is `approved` with no result, except those of the kinds in `except` (which resume on their own), is recorded
   * `failed` with reason `interrupted` and raises one `box.notice` (the approval list shows which one). It runs no executor: the state the approval saw may be gone.
   */
  interruptStranded(except: readonly ActionKind[]): void;
  /** KBOX-60 F3 for one approval: recorded `failed`/`interrupted` with its one notice, only while it is approved with no result; whether it was. */
  interruptOne(approvalId: string): boolean;
  /** Expires every pending proposal older than 14 days. */
  sweep(): void;
  /** KBOX-62: expires every pending proposal naming the key, each as an expiry writes it (a key being deleted takes no other action). */
  expireNaming(keyref: string): void;
}

interface Row {
  readonly approval_id: string;
  readonly kind: string;
  readonly title: string;
  readonly slot: string;
  readonly opened_at: number;
  readonly expires_at: number;
  readonly status: string;
  readonly revision: number;
  readonly requester: string;
  readonly action_json: string;
  readonly digest_hex: string;
  readonly reason_json: string | null;
  readonly proof_json: string | null;
}

const COLUMNS = 'approval_id, kind, title, slot, opened_at, expires_at, status, revision, requester, action_json, digest_hex, reason_json, proof_json';

function actionOf(row: Row): Action {
  const parsed = parseAction(JSON.parse(row.action_json));
  if (!parsed.ok) throw new ApiError('internal');
  return parsed.value;
}

/**
 * False for a row a later release wrote, in a kind, a member or a requester this one does not know: an update that was rolled back can leave one
 * (KBOX-6). Such a request is named on the phone and never decided; the others go on.
 */
const readable = (row: Row): boolean => parseAction(JSON.parse(row.action_json)).ok && parseRequester(row.requester) !== undefined;

function requesterOf(row: Row): Requester {
  const r = parseRequester(row.requester);
  if (r === undefined) throw new ApiError('internal');
  return r;
}

/**
 * When the owner last refused, or let expire unanswered, a request the box itself opened in this slot (KBOX-52): the time the approval records
 * for it: the refusal's `decided_at`, and for an expiry the request's own `expires_at` (when it expired; `decided_at` is only when a sweep ran).
 * undefined when the box's latest request there is still pending or was approved, or there is none; a token's or the app's request
 * (a manual "replace now") never counts.
 */
export function lastBoxRequestEnd(db: DatabaseSync, slot: string): { readonly outcome: 'denied' | 'expired'; readonly at: number } | undefined {
  const latest = db.prepare("SELECT status, decided_at, expires_at FROM approvals WHERE slot = ? AND requester = 'box' ORDER BY opened_at DESC, rowid DESC LIMIT 1").get(slot) as
    | { status: string; decided_at: number | null; expires_at: number }
    | undefined;
  if (latest === undefined) return undefined;
  if (latest.status === 'expired') return { outcome: 'expired', at: latest.expires_at };
  return latest.status === 'denied' && latest.decided_at !== null ? { outcome: 'denied', at: latest.decided_at } : undefined;
}

export function createApprovals(deps: ApprovalsDeps): Approvals {
  const { db } = deps;
  let enrolPushUnseen = false;

  const write = <T>(work: () => T): T => {
    const result = inTransaction(db, work);
    deps.hub.notify();
    return result;
  };
  const row = (approvalId: string): Row | undefined => db.prepare(`SELECT ${COLUMNS} FROM approvals WHERE approval_id = ?`).get(approvalId) as Row | undefined;
  const pendingIn = (slot: string): Row | undefined => db.prepare(`SELECT ${COLUMNS} FROM approvals WHERE slot = ? AND status = 'pending'`).get(slot) as Row | undefined;
  const pendingRows = (): Row[] => db.prepare(`SELECT ${COLUMNS} FROM approvals WHERE status = 'pending' ORDER BY opened_at, approval_id`).all() as unknown as Row[];
  const audit = (action: Parameters<Audit['append']>[0]['action'], subject: string, detail: Readonly<Record<string, string | number | boolean>>, actor?: string): void =>
    deps.audit.append({ action, subject, at: deps.clock.now(), detail, ...(actor === undefined ? {} : { actor }) });

  /** Expires these pending approvals: each row, its `approval.decided` event and its audit row, as an expiry at its time writes them. */
  const expire = (stale: readonly { readonly approval_id: string }[]): void => {
    const now = deps.clock.now();
    if (stale.length === 0) return;
    write(() => {
      for (const { approval_id } of stale) {
        db.prepare("UPDATE approvals SET status = 'expired', decided_at = ?, proof_json = NULL WHERE approval_id = ?").run(now, approval_id);
        insertEvent(db, now, 'approval.decided', { approval_id, decision: 'expired' });
      }
    });
    for (const { approval_id } of stale) audit('approval.decided', approval_id, { decision: 'expired' });
  };
  const sweep = (): void => {
    deps.approvers.expire();
    expire(db.prepare("SELECT approval_id FROM approvals WHERE status = 'pending' AND expires_at <= ?").all(deps.clock.now()) as unknown as { approval_id: string }[]);
  };
  const expireNaming = (keyref: string): void => {
    expire(pendingRows().filter(readable).filter((r) => {
      const action = actionOf(r);
      return 'keyref' in action && action.keyref === keyref;
    }));
  };

  const coverage = (action: Action): 'windowed' | 'anchored' | 'none' | null | undefined => ('keyref' in action ? deps.meta.coverageOf(action.keyref) : undefined);

  const enrolPush = (): void => {
    const waiting = (db.prepare("SELECT count(*) AS n FROM approvals WHERE status = 'pending' AND kind = 'enrol'").get() as { n: number }).n;
    deps.push.send({ title: 'Machines wait to be enrolled', kind: 'enrol', count: waiting });
    enrolPushUnseen = true;
  };

  const propose: Approvals['propose'] = ({ action, requester, reason }) => {
    sweep();
    if (deps.vet(action) === 'rejected') throw new ApiError('rejected', 'not_allowed');
    if (action.kind === 'approver_remove') {
      const ids = deps.approvers.ids();
      if (!ids.includes(action.approver_id)) throw new ApiError('rejected', 'unknown_approver');
      if (ids.length <= 1) throw new ApiError('rejected', 'last_approver');
    }
    const slot = slotOf(action);
    const title = titleOf(action);
    const digest = Buffer.from(actionDigest(action)).toString('hex');
    const now = deps.clock.now();
    const unreadable = pendingIn(slot);
    if (unreadable !== undefined && !readable(unreadable)) expire([unreadable]);
    const held = pendingIn(slot);
    const decision: SlotDecision = decideSlot(held === undefined ? undefined : requesterOf(held), requester);
    if (decision === 'taken' && held !== undefined) throw new ApiError('slot_taken', { pending_approval_id: held.approval_id });
    const reasonJson = reason === undefined ? null : JSON.stringify(reason);
    const outcome = write(() => {
      if (held === undefined || decision === 'open') {
        const approvalId = `apr_${Buffer.from(deps.random.bytes(12)).toString('base64url')}`;
        db.prepare(`INSERT INTO approvals (approval_id, kind, title, slot, opened_at, expires_at, status, revision, requester, action_json, digest_hex, reason_json) VALUES (?, ?, ?, ?, ?, ?, 'pending', 1, ?, ?, ?, ?)`).run(
          approvalId,
          action.kind,
          title,
          slot,
          now,
          now + PROPOSAL_TTL_MS,
          requesterText(requester),
          JSON.stringify(action),
          digest,
          reasonJson,
        );
        insertEvent(db, now, 'approval.opened', { approval_id: approvalId, approval_kind: action.kind, title, slot, revision: 1 });
        return { approvalId, revision: 1 };
      }
      const revision = held.revision + 1;
      db.prepare('UPDATE approvals SET kind = ?, title = ?, revision = ?, requester = ?, action_json = ?, digest_hex = ?, reason_json = ? WHERE approval_id = ?').run(
        action.kind,
        title,
        revision,
        requesterText(requester),
        JSON.stringify(action),
        digest,
        reasonJson,
        held.approval_id,
      );
      insertEvent(db, now, 'approval.opened', { approval_id: held.approval_id, approval_kind: action.kind, title, slot, revision });
      return { approvalId: held.approval_id, revision };
    });
    audit('approval.proposed', outcome.approvalId, { kind: action.kind, slot, revision: outcome.revision, decision: decision === 'taken' ? 'open' : decision });
    if (pushOnOpen(decision, action, enrolPushUnseen)) {
      if (action.kind === 'enrol') enrolPush();
      else deps.push.send({ title, kind: action.kind });
    }
    return { approval_id: outcome.approvalId, status: 'pending', slot, revision: outcome.revision, replaced: decision !== 'open' };
  };

  /** The facts a page shows beside the stored action: the new phone's fingerprint, an update's changes. */
  const pageFacts = (action: Action): Pick<PageContext, 'fingerprint' | 'update' | 'fallsTo' | 'runtimeDestination' | 'deletion' | 'sparesUsable'> => {
    if (action.kind === 'approver_add') return { fingerprint: deps.approvers.fingerprint(action) };
    const update = action.kind === 'install_update' ? deps.updateChanges?.(action) : undefined;
    return update === undefined ? (deps.pageFacts?.(action) ?? {}) : { update };
  };

  /** An approver_add page is shown, and can be approved, only while the device it names waits (KBOX-7: box-originated). */
  const decidable = (action: Action): boolean => action.kind !== 'approver_add' || deps.approvers.awaits(action);

  const queue = (): readonly QueueItem[] => {
    sweep();
    enrolPushUnseen = false;
    return pendingRows().filter(readable).flatMap((r) => {
      const action = actionOf(r);
      if (!decidable(action)) return [];
      const reason = r.reason_json === null ? undefined : (JSON.parse(r.reason_json) as Reason);
      const cov = coverage(action);
      const page = renderPage(action, { requester: requesterOf(r), ...(reason === undefined ? {} : { reason }), ...(cov === undefined ? {} : { coverage: cov }), ...pageFacts(action) });
      const nonce = deps.approvers.nonce({ kind: 'decide', approvalId: r.approval_id, revision: r.revision });
      return [
        {
          approval_id: r.approval_id,
          revision: r.revision,
          kind: action.kind,
          title: page.title,
          lines: page.lines,
          ...(page.fingerprint === undefined ? {} : { fingerprint: page.fingerprint }),
          digest_b64: Buffer.from(r.digest_hex, 'hex').toString('base64url'),
          nonce_b64: Buffer.from(nonce).toString('base64url'),
          expires_at: r.expires_at,
        },
      ];
    });
  };

  /** An approval that ends without being executed keeps no proof: root never spent it, so it must not outlive the approval. */
  const recordResult = (approvalId: string, result: 'done' | 'failed', reason: string): void => {
    db.prepare("UPDATE approvals SET result = ?, result_code = ?, proof_json = CASE WHEN ? = 'failed' THEN NULL ELSE proof_json END WHERE approval_id = ?").run(result, reason, result, approvalId);
    insertEvent(db, deps.clock.now(), 'approval.executed', { approval_id: approvalId, result, reason_code: reason });
  };
  const executed = (approvalId: string, result: 'done' | 'failed', reason: string): void => {
    write(() => recordResult(approvalId, result, reason));
    audit('approval.executed', approvalId, { result, reason_code: reason });
  };

  const interruptStranded: Approvals['interruptStranded'] = (except) => {
    const open = db.prepare(`SELECT ${COLUMNS} FROM approvals WHERE status = 'approved' AND result IS NULL ORDER BY decided_at, approval_id`).all() as unknown as Row[];
    // A request a later release wrote is resumed by nobody here, whatever its kind.
    for (const r of open) if (!readable(r) || !except.some((kind) => kind === r.kind)) interruptOne(r.approval_id);
  };
  const interruptOne = (approvalId: string): boolean => {
    const interrupted = write(() => {
      const open = db.prepare("SELECT 1 AS one FROM approvals WHERE approval_id = ? AND status = 'approved' AND result IS NULL").get(approvalId) !== undefined;
      if (!open) return false;
      recordResult(approvalId, 'failed', 'interrupted');
      insertEvent(db, deps.clock.now(), 'box.notice', { code: 'approval_interrupted', text: 'approval interrupted' });
      return true;
    });
    if (interrupted) audit('approval.executed', approvalId, { result: 'failed', reason_code: 'interrupted' });
    return interrupted;
  };

  const decide: Approvals['decide'] = async (approvalId, decision, proof) => {
    sweep();
    const held = row(approvalId);
    if (held === undefined) throw new ApiError('not_found');
    if (held.status !== 'pending') throw new ApiError('conflict', 'not_pending');
    if (!readable(held)) throw new ApiError('conflict', 'later_release');
    if (decision === 'approve' && !decidable(actionOf(held))) throw new ApiError('conflict', 'no_registration');
    const digest = Uint8Array.from(Buffer.from(held.digest_hex, 'hex'));
    const challenge = decision === 'approve' ? approvalChallenge : denialChallenge;
    const verdict = deps.approvers.check({ kind: 'decide', approvalId, revision: held.revision }, (nonce) => challenge(approvalId, digest, nonce), proof);
    if (!verdict.ok) throw new ApiError('forbidden', 'proof_refused');
    const action = actionOf(held);
    const now = deps.clock.now();
    const kept: ApprovalProof = { approval_id: approvalId, ...verdict.proof };
    const status = decision === 'approve' ? 'approved' : 'denied';
    const changed = write(() => {
      const done = db
        .prepare("UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, proof_json = ? WHERE approval_id = ? AND status = 'pending' AND revision = ? AND digest_hex = ?")
        .run(status, now, verdict.approverId, decision === 'approve' && PROOF_KEPT.includes(action.kind) ? JSON.stringify(kept) : null, approvalId, held.revision, held.digest_hex).changes;
      if (done === 1) insertEvent(db, now, 'approval.decided', { approval_id: approvalId, decision: status });
      return done === 1;
    });
    if (!changed) throw new ApiError('conflict', 'not_pending');
    audit('approval.decided', approvalId, { decision: status }, verdict.approverId);
    if (decision === 'deny') return { decision: 'denied' };

    const stored: StoredApproval = { approvalId, revision: held.revision, action, requester: requesterOf(held), proof: PROOF_KEPT.includes(action.kind) ? kept : undefined };
    const executor = deps.executors[action.kind];
    const execution: ExecuteResult = executor === undefined ? { result: 'failed', reason: 'no_executor' } : await executor(stored);
    if (execution.result !== 'waiting') executed(approvalId, execution.result, execution.result === 'done' ? 'ok' : execution.reason);
    return { decision: 'approved', execution };
  };

  return {
    propose,
    queue,
    unreadable: () => pendingRows().filter((r) => !readable(r)).map((r) => ({ title: r.title })),
    decide,
    executed,
    sweep,
    expireNaming,
    interruptStranded,
    interruptOne,
    enrolStatus(tokenSha256) {
      sweep();
      if (db.prepare('SELECT 1 AS one FROM machines WHERE token_sha256 = ?').get(tokenSha256) !== undefined) return 'approved';
      const rows = db.prepare(`SELECT ${COLUMNS} FROM approvals WHERE kind = 'enrol' ORDER BY opened_at DESC`).all() as unknown as Row[];
      const found = rows.filter(readable).find((r) => {
        const a = actionOf(r);
        return a.kind === 'enrol' && a.token_sha256 === tokenSha256;
      });
      if (found === undefined) return undefined;
      // An approved enrol whose machine could not be added (its label was taken meanwhile) did not enrol anything.
      return found.status === 'pending' ? 'pending' : found.status === 'expired' ? 'expired' : 'denied';
    },
    waiting(kind) {
      const rows = db.prepare(`SELECT ${COLUMNS}, decided_at FROM approvals WHERE kind = ? AND status = 'approved' AND result IS NULL ORDER BY decided_at, approval_id`).all(kind) as unknown as (Row & { decided_at: number })[];
      return rows.filter(readable).map((r) => ({ approvalId: r.approval_id, action: actionOf(r), decidedAt: r.decided_at }));
    },
    pending(kind) {
      return pendingRows()
        .filter((r) => r.kind === kind && readable(r))
        .map((r) => ({ approvalId: r.approval_id, action: actionOf(r) }));
    },
    storedProof(approvalId) {
      const r = row(approvalId);
      return r?.proof_json === null || r === undefined ? undefined : (JSON.parse(r.proof_json) as ApprovalProof);
    },
  };
}
