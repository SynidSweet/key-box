// What the box's answers look like, parsed at the edge into closed types. Pure. A reader takes the parsed JSON and gives the value, or
// undefined when the answer is not of that form; members the box may add later are passed over.
import { ERROR_CODES } from '../../src/pure/errors.ts';
import type { ErrorCode } from '../../src/pure/errors.ts';

export type Reader<T> = (json: unknown) => T | undefined;

type Json = Readonly<Record<string, unknown>>;
const object = (v: unknown): Json | undefined => (typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Json) : undefined);
const string = (v: unknown): string | undefined => (typeof v === 'string' ? v : undefined);
const count = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
const oneOf = <const T extends string>(v: unknown, ...all: readonly T[]): T | undefined => all.find((a) => a === v);

/** Every item read, or nothing. */
function list<T>(v: unknown, read: Reader<T>): readonly T[] | undefined {
  if (!Array.isArray(v)) return undefined;
  const out: T[] = [];
  for (const item of v as unknown[]) {
    const one = read(item);
    if (one === undefined) return undefined;
    out.push(one);
  }
  return out;
}

export interface BoxError {
  readonly code: ErrorCode;
  /** The box's reason name, or the id of the approval that holds the slot. */
  readonly detail: string | undefined;
}

export const readError: Reader<BoxError> = (json) => {
  const error = object(object(json)?.['error']);
  const code = ERROR_CODES.find((c) => c === error?.['code']);
  if (code === undefined) return undefined;
  const detail = object(error?.['detail']);
  return { code, detail: string(detail?.['code']) ?? string(detail?.['pending_approval_id']) };
};

export const readEnrolled: Reader<'active'> = (json) => oneOf(object(json)?.['status'], 'active');

export interface Meta {
  readonly cursor: number;
  readonly release: string;
  readonly epoch: string;
  readonly keys: readonly { readonly keyref: string; readonly class: string; readonly status: string; readonly nextChangeAt: number | null }[];
  readonly machines: readonly { readonly label: string; readonly scope: string; readonly revoked: boolean }[];
  readonly waiting: readonly { readonly title: string; readonly expiresAt: number }[];
}

export const readMeta: Reader<Meta> = (json) => {
  const top = object(json);
  const box = object(top?.['box']);
  const cursor = count(top?.['cursor']);
  const release = string(box?.['release']);
  const epoch = string(box?.['epoch']);
  const keys = list(top?.['keys'], (v) => {
    const key = object(v);
    const keyref = string(key?.['keyref']);
    const klass = string(key?.['class']);
    const status = string(key?.['status']);
    const due = object(key?.['schedule'])?.['next_due_at'];
    const nextChangeAt = due === null ? null : count(due);
    return keyref === undefined || klass === undefined || status === undefined || nextChangeAt === undefined ? undefined : { keyref, class: klass, status, nextChangeAt };
  });
  const machines = list(top?.['machines'], (v) => {
    const machine = object(v);
    const label = string(machine?.['label']);
    const scope = string(machine?.['scope']);
    const revoked = machine?.['revoked'];
    return label === undefined || scope === undefined || typeof revoked !== 'boolean' ? undefined : { label, scope, revoked };
  });
  const waiting = list(top?.['approvals'], (v) => {
    const approval = object(v);
    const title = string(approval?.['title']);
    const expiresAt = count(approval?.['expires_at']);
    return title === undefined || expiresAt === undefined ? undefined : { title, expiresAt };
  });
  return cursor === undefined || release === undefined || epoch === undefined || keys === undefined || machines === undefined || waiting === undefined ? undefined : { cursor, release, epoch, keys, machines, waiting };
};

export interface OverBudget {
  readonly item: string;
  readonly measured: number;
  readonly budget: number;
  readonly unit: string;
}

/** The bootstrap facts: only `bench.over` is read; null while the box has measured nothing. */
export const readFacts: Reader<{ readonly over: readonly OverBudget[] | null }> = (json) => {
  const facts = object(json);
  if (facts === undefined) return undefined;
  const bench = object(facts['bench']);
  if (bench === undefined || bench['over'] === undefined) return { over: null };
  const over = list(bench['over'], (v) => {
    const item = object(v);
    const name = string(item?.['item']);
    const measured = count(item?.['measured']);
    const budget = count(item?.['budget']);
    const unit = string(item?.['unit']);
    return name === undefined || measured === undefined || budget === undefined || unit === undefined ? undefined : { item: name, measured, budget, unit };
  });
  return over === undefined ? undefined : { over };
};

/** What `POST /api/keys` did: made at once, or waiting for the owner's approval or paste. */
export type AddedKey =
  | { readonly kind: 'made'; readonly keyref: string; readonly class: string; readonly status: string }
  | { readonly kind: 'approve'; readonly keyref: string; readonly class: string }
  | { readonly kind: 'paste'; readonly keyref: string; readonly class: string; readonly pasteId: string };

export const readAddedKey: Reader<AddedKey> = (json) => {
  const answer = object(json);
  const keyref = string(answer?.['keyref']);
  const klass = string(answer?.['class']);
  if (keyref === undefined || klass === undefined) return undefined;
  const status = string(answer?.['status']);
  const pasteId = string(answer?.['paste_task_id']);
  if (status !== undefined) return { kind: 'made', keyref, class: klass, status };
  if (string(answer?.['approval_id']) !== undefined) return { kind: 'approve', keyref, class: klass };
  return pasteId === undefined || !/^apr_[A-Za-z0-9_-]{16}$/.test(pasteId) ? undefined : { kind: 'paste', keyref, class: klass, pasteId };
};

export const readProposed: Reader<{ readonly approvalId: string }> = (json) => {
  const approvalId = string(object(json)?.['approval_id']);
  return approvalId === undefined ? undefined : { approvalId };
};

export const readUpdate: Reader<{ readonly approvalId: string; readonly hash: string }> = (json) => {
  const answer = object(json);
  const approvalId = string(answer?.['approval_id']);
  const hash = string(answer?.['hash']);
  return approvalId === undefined || hash === undefined ? undefined : { approvalId, hash };
};

/** The events that say something about one approval; every other kind is `other`. */
export type BoxEvent =
  | { readonly kind: 'opened'; readonly approvalId: string }
  | { readonly kind: 'decided'; readonly approvalId: string; readonly decision: 'approved' | 'denied' | 'expired' }
  | { readonly kind: 'executed'; readonly approvalId: string; readonly result: 'done' | 'failed'; readonly reason: string }
  | { readonly kind: 'update'; readonly approvalId: string; readonly state: 'pending' | 'installed' | 'rolled_back' }
  | { readonly kind: 'other' };

const readEvent: Reader<BoxEvent> = (json) => {
  const event = object(json);
  const kind = string(event?.['kind']);
  const data = object(event?.['data']);
  if (kind === undefined || data === undefined) return undefined;
  if (kind !== 'approval.opened' && kind !== 'approval.decided' && kind !== 'approval.executed' && kind !== 'update.state') return { kind: 'other' };
  const approvalId = string(data['approval_id']);
  if (approvalId === undefined) return undefined;
  if (kind === 'approval.opened') return { kind: 'opened', approvalId };
  if (kind === 'approval.decided') {
    const decision = oneOf(data['decision'], 'approved', 'denied', 'expired');
    return decision === undefined ? undefined : { kind: 'decided', approvalId, decision };
  }
  if (kind === 'approval.executed') {
    const result = oneOf(data['result'], 'done', 'failed');
    const reason = string(data['reason_code']);
    return result === undefined || reason === undefined ? undefined : { kind: 'executed', approvalId, result, reason };
  }
  const state = oneOf(data['state'], 'pending', 'installed', 'rolled_back');
  return state === undefined ? undefined : { kind: 'update', approvalId, state };
};

export const readEvents: Reader<{ readonly cursor: number; readonly events: readonly BoxEvent[] }> = (json) => {
  const answer = object(json);
  const cursor = count(answer?.['cursor']);
  const events = list(answer?.['events'], readEvent);
  return cursor === undefined || events === undefined ? undefined : { cursor, events };
};
