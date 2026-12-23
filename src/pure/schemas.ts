// KBOX-29, KBOX-31, KBOX-50: untrusted input becomes a typed value at the edge, or a refusal that says nothing about the
// input. The same closed-object parser backs request bodies, query strings, event data and audit detail.
import { AdapterError } from './errors.ts';
import { REVOKE_CODES } from './revoke-codes.ts';

export type Parsed<T> = { readonly ok: true; readonly value: T } | { readonly ok: false };

// --- fields -----------------------------------------------------------------------------------------------------

interface TextField {
  readonly kind: 'text';
  readonly pattern: RegExp;
}
interface IntField {
  readonly kind: 'int';
  readonly min: number;
  readonly max: number;
}
interface OneOfField<V extends readonly string[]> {
  readonly kind: 'oneOf';
  readonly values: V;
}
interface TrueField {
  readonly kind: 'true';
}
interface BoolField {
  readonly kind: 'bool';
}
type BaseField = TextField | IntField | OneOfField<readonly string[]> | TrueField | BoolField;
type OptionalOf<F extends BaseField> = F & { readonly optional: true };
export type Field = BaseField | OptionalOf<BaseField>;
export type Schema = Readonly<Record<string, Field>>;

export const text = (pattern: RegExp): TextField => ({ kind: 'text', pattern });
export const int = (min = 0, max = Number.MAX_SAFE_INTEGER): IntField => ({ kind: 'int', min, max });
export const oneOf = <const V extends readonly string[]>(...values: V): OneOfField<V> => ({ kind: 'oneOf', values });
export const isTrue: TrueField = { kind: 'true' };
export const isBool: BoolField = { kind: 'bool' };
export const optional = <F extends BaseField>(field: F): OptionalOf<F> => ({ ...field, optional: true });

type ValueOf<F> = F extends { kind: 'text' } ? string : F extends { kind: 'int' } ? number : F extends { kind: 'oneOf'; values: infer V extends readonly string[] } ? V[number] : F extends { kind: 'true' } ? true : F extends { kind: 'bool' } ? boolean : never;
type RequiredKeys<S extends Schema> = { [K in keyof S]: S[K] extends { optional: true } ? never : K }[keyof S];
type OptionalKeys<S extends Schema> = { [K in keyof S]: S[K] extends { optional: true } ? K : never }[keyof S];
type Flat<T> = { [K in keyof T]: T[K] };
export type Infer<S extends Schema> = Flat<{ [K in RequiredKeys<S>]: ValueOf<S[K]> } & { [K in OptionalKeys<S>]?: ValueOf<S[K]> }>;

// --- the shapes of names the box writes ---------------------------------------------------------------------------

/** A machine label: chosen by the enrolling machine, so it is held to a short name. */
export const LABEL = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
/** A name the box itself chose: key reference, route, approval id, project. */
export const NAME = /^[A-Za-z0-9/][A-Za-z0-9._:/@-]{0,127}$/;
/**
 * A Vercel project name as the box takes it (KBOX-26, UNVERIFIED `vercel.create-project-answer`): lower-case, so `/`, `:` and a leading dot can
 * never reach a path. The shape of a name the box sends or builds a path from; a project id (`prj_...`) fits it too.
 */
export const PROJECT_NAME = /^[a-z0-9][a-z0-9._-]{0,99}$/;
/** A code: a reason, a step, a state. */
export const CODE = /^[a-z][a-z0-9_]{0,63}$/;
/** The one-line title of an approval, printable ASCII only. */
export const TITLE = /^[\x20-\x7e]{1,200}$/;
export const REQUEST_ID = /^req_[A-Za-z0-9_-]{12}$/;
export const ADDRESS = /^[0-9A-Fa-f.:]{2,45}$/;
export const NETWORK = /^[0-9a-f.:]{3,45}\/(24|48)$/;

const MAX_TEXT = 512;

// --- the parser -----------------------------------------------------------------------------------------------------

const refused = { ok: false } as const;

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return false;
  const proto: unknown = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function fieldValue(field: Field, raw: unknown, fromQuery: boolean): Parsed<unknown> {
  switch (field.kind) {
    case 'text':
      return typeof raw === 'string' && raw.length <= MAX_TEXT && field.pattern.test(raw) ? { ok: true, value: raw } : refused;
    case 'oneOf':
      return typeof raw === 'string' && field.values.includes(raw) ? { ok: true, value: raw } : refused;
    case 'true':
      return !fromQuery && raw === true ? { ok: true, value: true } : refused;
    case 'bool':
      return !fromQuery && typeof raw === 'boolean' ? { ok: true, value: raw } : refused;
    case 'int': {
      const n = fromQuery ? (typeof raw === 'string' && /^\d{1,15}$/.test(raw) ? Number(raw) : Number.NaN) : raw;
      return typeof n === 'number' && Number.isSafeInteger(n) && n >= field.min && n <= field.max ? { ok: true, value: n } : refused;
    }
  }
}

function parseMembers<S extends Schema>(schema: S, input: Record<string, unknown>, fromQuery: boolean): Parsed<Infer<S>> {
  for (const name of Object.keys(input)) if (!Object.hasOwn(schema, name)) return refused;
  const out: Record<string, unknown> = {};
  for (const [name, field] of Object.entries(schema)) {
    if (!Object.hasOwn(input, name)) {
      if ('optional' in field) continue;
      return refused;
    }
    const parsed = fieldValue(field, input[name], fromQuery);
    if (!parsed.ok) return refused;
    out[name] = parsed.value;
  }
  return { ok: true, value: out as Infer<S> };
}

/** A closed object: every member known, required ones present, each of its type and shape. Nothing of the input is kept in a refusal. */
export function parseObject<S extends Schema>(schema: S, input: unknown): Parsed<Infer<S>> {
  return isPlainObject(input) ? parseMembers(schema, input, false) : refused;
}

/** The same for a query string: members are strings, an integer is its decimal text, a repeated member is refused. */
export function parseQuery<S extends Schema>(schema: S, params: URLSearchParams): Parsed<Infer<S>> {
  const seen: Record<string, string> = {};
  for (const [name, value] of params) {
    if (Object.hasOwn(seen, name)) return refused;
    seen[name] = value;
  }
  return parseMembers(schema, seen, true);
}

const BOM = [0xef, 0xbb, 0xbf] as const;

/** A request body as JSON: valid UTF-8 without a byte order mark, one JSON value. */
export function decodeJsonBody(bytes: Uint8Array): Parsed<unknown> {
  if (bytes.length >= 3 && BOM.every((b, i) => bytes[i] === b)) return refused;
  let textOf: string;
  try {
    textOf = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return refused;
  }
  try {
    return { ok: true, value: JSON.parse(textOf) as unknown };
  } catch {
    return refused;
  }
}

/** JSON text from an upstream platform. A failure is a fixed error: the text may hold a new key and is never quoted. */
export function parseUpstreamJson(textOf: string): unknown {
  try {
    return JSON.parse(textOf) as unknown;
  } catch {
    throw new AdapterError('bad_response');
  }
}

// --- events (KBOX-31): the closed list of kinds and their data --------------------------------------------------------

/** KBOX-31 (revision 6): the box notices of the spare key pool, each code with its one text. */
export const SPARE_NOTICES = {
  spare_dead: 'spare key stopped working',
  spare_lost: 'spare key not kept',
  spare_switched_on: 'spare key switched on outside the box',
  spare_bind_undone: 'spare key could not be told apart',
  spare_key_gone: 'spare key of an erased key',
  /** KBOX-72 step 4: the reactivation of a key the box switched off by a wrong binding was never answered `done` or `absent`. */
  spare_undo_failed: 'key switched off by mistake is still off',
} as const;

/** KBOX-31 (revision 6): the reason codes a run that takes a spare may fail with, beside the earlier ones. */
export const SPARE_REASON_CODES = ['pool_exhausted', 'spare_unreachable', 'master_refused', 'spares_failing', 'spare_moved'] as const;

export const BOX_NOTICE_TEXTS = ['credential withheld','orphan key found', 'delivery unacknowledged', 'rotation skipped', 'grant suspended', 'approval interrupted', 'key deletion waiting', SPARE_NOTICES.spare_dead, SPARE_NOTICES.spare_lost, SPARE_NOTICES.spare_switched_on, SPARE_NOTICES.spare_bind_undone, SPARE_NOTICES.spare_key_gone, SPARE_NOTICES.spare_undo_failed] as const;

export const EVENT_SCHEMAS = {
  'approval.opened': { approval_id: text(NAME), approval_kind: text(CODE), title: text(TITLE), slot: text(NAME), revision: int() },
  'approval.decided': { approval_id: text(NAME), decision: oneOf('approved', 'denied', 'expired') },
  'approval.executed': { approval_id: text(NAME), result: oneOf('done', 'failed'), reason_code: text(CODE) },
  'key.changed': { keyref: text(NAME) },
  'rotation.state': { run_id: text(NAME), keyref: text(NAME), state: text(CODE), step: text(CODE) },
  'rotation.failed': { run_id: text(NAME), keyref: text(NAME), step: text(CODE), reason_code: text(CODE), old_key_works: isBool },
  'rotation.old_key_still_on': { run_id: text(NAME), keyref: text(NAME), gen: int(1) },
  'delivery.ready': { delivery_id: text(NAME), keyref: text(NAME), project: text(NAME), name: text(NAME), gen: int(1) },
  'share.version': { version: int() },
  'machine.changed': { label: text(LABEL), change: oneOf('enrolled', 'revoked') },
  'token.new_network': { label: text(LABEL), network: text(NETWORK) },
  'update.state': { approval_id: text(NAME), state: oneOf('pending', 'installed', 'rolled_back') },
  'box.notice': { code: text(CODE), text: oneOf(...BOX_NOTICE_TEXTS) },
} as const satisfies Readonly<Record<string, Schema>>;

export type EventKind = keyof typeof EVENT_SCHEMAS;
export type EventData<K extends EventKind> = Infer<(typeof EVENT_SCHEMAS)[K]>;

export const EVENT_KINDS = Object.keys(EVENT_SCHEMAS) as readonly EventKind[];

export const isEventKind = (kind: string): kind is EventKind => Object.hasOwn(EVENT_SCHEMAS, kind);

export function parseEventData<K extends EventKind>(kind: K, data: unknown): Parsed<EventData<K>> {
  return parseObject(EVENT_SCHEMAS[kind], data) as Parsed<EventData<K>>;
}

// --- audit (KBOX-50): a closed detail object per action ---------------------------------------------------------------

export const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'OTHER'] as const;

/** The actions the box writes. A unit that writes a new action adds its closed detail here. */
export const AUDIT_SCHEMAS = {
  'api.request': {
    request_id: text(REQUEST_ID),
    method: oneOf(...HTTP_METHODS),
    status: int(100, 599),
    code: optional(text(CODE)),
    cause: optional(text(CODE)),
    source: optional(text(ADDRESS)),
  },
  // kernel-approve (KBOX-7, KBOX-9, KBOX-11, KBOX-20, KBOX-49): the row's ref is the approval id, the approver id or the label.
  'approval.proposed': { kind: text(CODE), slot: text(NAME), revision: int(1), decision: oneOf('open', 'replace', 'takeover') },
  'approval.decided': { decision: oneOf('approved', 'denied', 'expired') },
  'approval.executed': { result: oneOf('done', 'failed'), reason_code: text(CODE) },
  /** A passkey assertion or device signature that did not hold: the purpose and a fixed code, nothing of the proof. */
  'proof.refused': { purpose: oneOf('view', 'op', 'register', 'decide'), code: text(CODE), suppressed: optional(int(1)) },
  'view.opened': {},
  'approver.registered': { via: oneOf('setup', 'recovery', 'approver_add') },
  'approver.removed': { via: oneOf('recovery', 'approver_remove') },
  /** Recovery replaced the approvers. No code, no text. */
  'recovery.used': {},
  'trust.refused': { change: oneOf('setup', 'recovery', 'approver_add', 'approver_remove'), code: text(CODE) },
  'enrol.window_opened': {},
  'enrol.accepted': { scope: oneOf('control', 'relay') },
  'token.revoked': {},
  'key.issued': {},
  'key.revoked': {},
  /** KBOX-60: an approved set_schedule was written; the row's ref is the keyref. */
  'key.schedule_set': { rotate_every_days: int(1), grace_hours: int() },
  /** KBOX-60: an approved demote was written; the class the key had and the one it has now. */
  'key.demoted': { from: oneOf('ordinary', 'admin', 'master'), to: oneOf('ordinary', 'admin', 'master') },
  /** KBOX-26: an approved domain change was made at Vercel; the row's ref is the approval id. */
  'vercel.domain_changed': { project: text(PROJECT_NAME), op: oneOf('add', 'remove', 'move'), domain: text(/^[a-z0-9][a-z0-9.-]{0,252}$/) },
  /** KBOX-26: an approved team setting was made at Vercel; the row's ref is the approval id. The value is left out for `description`. */
  'vercel.team_setting_changed': { setting: text(/^[a-zA-Z][a-zA-Z0-9_.-]{0,63}$/), value: optional(text(/^[\x20-\x7e]{1,256}$/)) },
  /** KBOX-26: a project was created at Vercel with the master; the row's ref is the project name, its actor the token label. */
  'vercel.project_created': { name: text(PROJECT_NAME) },
  /** KBOX-61: an approved set_allow_rules was written; how many rule ids the key's set holds now (0 = the whole profile). The row's ref is the keyref. */
  'key.allow_rules_set': { count: int() },
  /** KBOX-55: core did not make a box-made key at start because another master row of its platform exists; the row's ref is the box key. */
  'box_key.conflict': {},
  // rotate (KBOX-51, KBOX-17, KBOX-34): the row's ref is the key reference (a delivery id for `delivery.acked`).
  'rotation.started': { run_id: text(NAME), origin: oneOf('schedule', 'owner', 'agent', 'approval', 'paste', 'create', 'reconcile', 'spare'), gen: int(1) },
  'rotation.step_failed': { run_id: text(NAME), step: text(CODE), code: text(CODE) },
  'rotation.completed': { run_id: text(NAME), gen: int(1) },
  'rotation.orphan_revoked': { run_id: text(NAME) },
  'rotation.restarted': { old_run: text(NAME), new_run: text(NAME) },
  /** KBOX-51 step 10: not proven dead yet; `code` is the cause of the pass (revoke-codes.ts); `reason` is `owner_ends` when nobody but the owner can end the old key (no platform key id, no retirer). */
  'rotation.revoke_unconfirmed': { run_id: text(NAME), gen: int(0), attempt: int(1), code: oneOf(...REVOKE_CODES), reason: optional(oneOf('owner_ends')) },
  'rotation.drive_failed': { run_id: text(NAME), code: text(CODE) },
  // delete-key (KBOX-62): the row's ref is the keyref.
  /** An approved delete opened its run; how many generations were live, and the rotation run it superseded, if any. */
  'key.delete_started': { run_id: text(NAME), live_gens: int(), superseded_run: optional(text(NAME)) },
  /** The first time a deletion could not prove every generation of its batch dead; who ends the weakest of its live generations. */
  'key.delete_unconfirmed': { run_id: text(NAME), ender: oneOf('issuer', 'retirer', 'owner') },
  /** The key's rows and vault files are erased; its platform, how many generation rows and destinations went. */
  'key.deleted': { run_id: text(NAME), platform: text(CODE), gens: int(), destinations: int() },
  /** KBOX-57: the schedule skipped a due key whose stored location its entry now refuses; the refusal code, once per key and code. */
  'rotation.refused': { code: text(CODE) },
  'delivery.acked': {},
  /** The hourly approvals sweep threw (core's own timer); a fixed code, nothing of the failure. The next sweep is still scheduled. */
  'approvals.sweep_failed': { code: text(CODE) },
  /** The updater's 5-second settle threw (core's own timer); a fixed code, nothing of the failure. The next settle is still scheduled. */
  'update.settle_failed': { code: text(CODE) },
  /** KBOX-6: one row per binary an update intake downloaded; the row's ref is H. `code` is the fixed refusal when it was not verified. */
  'update.download': { binary: oneOf('node', 'caddy'), result: oneOf('verified', 'refused'), code: optional(text(CODE)) },
  /** KBOX-24: the daily grant check removed a key's grants; the row's ref is the key, `code` names the permission or why the check failed. */
  'grant.suspended': { code: text(CODE) },
  /** KBOX-24: the daily grant check threw (core's own timer); a fixed code, nothing of the failure. The next check is still scheduled. */
  'grants.check_failed': { code: text(CODE) },
  /** A push service accepted one message. The row's ref is `push`; no endpoint, key or title is recorded. */
  'push.delivered': { status: int(100, 599) },
  /** A push service answered 404 or 410: that subscription was removed. */
  'push.subscription_removed': { status: int(100, 599) },
  /** One push did not arrive: a closed `code` (`bad_status` carries the status). */
  'push.failed': { code: text(CODE), status: optional(int(100, 599)) },
  /** An orphan temp file of a vault write was zero-filled and removed at start; the row's ref is the key, nothing else is recorded. */
  'vault.temp_swept': {},
  /** KBOX-3, KBOX-57: core refused a resolve or lend whose place is not the key's stored project (or a project-host key with none stored); the row's ref is the keyref, its actor the pass's label. */
  'lend.refused': { op: oneOf('resolve', 'lend'), code: oneOf('location_mismatch') },
  // relay (KBOX-13 step 9, KBOX-50): one row per relayed request; the row's ref is the keyref (or the route) and its actor the
  // pass's label. The query, the path and every body are left out; `rule_id` names the operation.
  'relay.request': {
    route: oneOf('relay', 'grants', 'unmatched'),
    method: oneOf(...HTTP_METHODS),
    status: int(100, 599),
    bytes: int(),
    source: optional(text(ADDRESS)),
    agent: optional(text(LABEL)),
    project: optional(text(NAME)),
    rule_id: optional(text(NAME)),
    code: optional(text(CODE)),
    reason: optional(text(CODE)),
  },
  /** The share writer could not refresh the share file (KBOX-33): a fixed code, nothing of the failure. The file is then served as stale. */
  'share.refresh_failed': { code: text(CODE) },
  // spare key pool (KBOX-68 to KBOX-73): the row's ref is the keyref; `seq` is the spare's number within the key. No value and no hint; no platform key id but in `spare.undo_failed`.
  /** One submit of spares settled: how many values it held and how many it refused. */
  'spares.pasted': { paste_id: text(NAME), held: int(), refused: int() },
  /** A status call at the platform for a spare, and what it came to; `outside` is true when the box undid a change made outside it. */
  'spare.state_set': { seq: int(1), to: oneOf('active', 'inactive'), outcome: oneOf('done', 'absent', 'refused', 'master_refused', 'unreachable'), outside: isBool },
  /** A rotation run took the spare as its generation. */
  'spare.taken': { seq: int(1), gen: int(1), run_id: text(NAME) },
  /** The box will not use the spare; `code` is the dead code. */
  'spare.dead': { seq: int(1), code: text(CODE) },
  'spare.bound': { seq: int(1) },
  'spare.unbound': { seq: int(1) },
  /** KBOX-72 step 4: the key the box switched off by a wrong binding was not switched on again; the owner switches it on by this id (an id, never a value). */
  'spare.undo_failed': { seq: int(1), platform_key_id: text(NAME) },
  'spare.proven': { seq: int(1) },
} as const satisfies Readonly<Record<string, Schema>>;

export type AuditAction = keyof typeof AUDIT_SCHEMAS;
export const isAuditAction = (action: string): action is AuditAction => Object.hasOwn(AUDIT_SCHEMAS, action);

export const AUDIT_ACTOR = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,63}$/;
