// KBOX-3, KBOX-14, KBOX-50, KBOX-57: core's side of the lend socket. Core re-checks every pass, grant, rule id and project the relay sends,
// and lends a value only for an admin key: the class check is here, in code, not in configuration, so a master or ordinary
// value never reaches the relay. Responses are scanned here too, against every value the box holds (master values
// included), so those values never leave core. The relay's audit rows are written here, closed.
import { readFileSync } from 'node:fs';
import type { Audit } from '../ports/audit.ts';
import type { Clock } from '../ports/clock.ts';
import type { EventLog } from '../ports/events.ts';
import type { MetaKey, MetaStore, TokenRecord, TokenStore } from '../ports/meta.ts';
import type { PlatformEntry } from '../ports/platform.ts';
import type { RelayProfile } from '../ports/relay-profile.ts';
import type { KeyLocation } from '../ports/types.ts';
import type { Vault } from '../ports/vault.ts';
import { VaultError } from '../pure/errors.ts';
import { scanForms } from '../pure/forms.ts';
import type { Form } from '../pure/forms.ts';
import { FRAME_BYTES, FRAME_END, acceptedMessage, refusalMessage, scanStepMessage } from '../pure/lend-protocol.ts';
import type { LendRefusal, LendRequest, RelayAuditRow } from '../pure/lend-protocol.ts';
import { createResponseScanner, parseCredentialShapes } from '../pure/scanner.ts';
import type { CredentialShapes, ResponseScanner } from '../pure/scanner.ts';
import { spareRef } from '../pure/spares.ts';
import { findTokenHash } from '../pure/tokens.ts';
import type { LendHandler, LendSession } from './lend-socket.ts';
import type { MintedValues } from './minted-values.ts';
import type { GenRow } from './rotation-store.ts';
import type { SpareRow } from './spare-store.ts';

export interface LendCoreDeps {
  readonly meta: MetaStore;
  /** The token store the machine API uses, so a new network seen by the relay notifies the same way. */
  readonly tokens: TokenStore;
  readonly vault: Vault;
  readonly audit: Audit;
  readonly events: EventLog;
  readonly registry: readonly PlatformEntry[];
  readonly shapes: CredentialShapes;
  readonly clock: Clock;
  /** Live minted values the scanner holds next to the stored ones (KBOX-14); adapters add to it. */
  readonly minted: MintedValues;
  /** A fixed code when core could not do part of its job. Never text of a value or a key. */
  readonly journal: (code: string) => void;
  /** KBOX-57: the key's stored location (its rotation record), read at every resolve and lend; undefined when none is stored. */
  readonly locationOf: (keyref: string) => KeyLocation | undefined;
  /** KBOX-62: whether the key has an open deletion: it is never lent, resolved or scanned, even with a grant row written behind the deletion. */
  readonly deleting: (keyref: string) => boolean;
  /**
   * KBOX-14 as amended: the generations the rotation store holds for a key; the scanner looks for the current one and every `grace` one, by
   * status. Absent where nothing rotates: the current generation and the one before it.
   */
  readonly generations?: (keyref: string) => readonly Pick<GenRow, 'gen' | 'status'>[];
  /**
   * KBOX-70: every spare row that is not `proven`, whatever its key's state; the scanner holds the value of each whose file the vault has.
   * Absent where no spare pool is wired: the held set is the keys' generations and the minted values only.
   */
  readonly spares?: () => readonly SpareRow[];
}

type Checked<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly code: LendRefusal };

const NOTICE = { code: 'credential_withheld', text: 'credential withheld' } as const;

/** The credential shapes of KBOX-14, from `src/data/credential-shapes.json`; a file that does not parse stops the caller. */
export function loadCredentialShapes(): CredentialShapes {
  const parsed = parseCredentialShapes(JSON.parse(readFileSync(new URL('../data/credential-shapes.json', import.meta.url), 'utf8')) as unknown);
  if (!parsed.ok) throw new RangeError('src/data/credential-shapes.json does not parse');
  return parsed.value;
}

export function createLendHandler(deps: LendCoreDeps): LendHandler {
  const profileOf = (platform: string): RelayProfile | undefined => deps.registry.find((e) => e.id === platform)?.relay;

  const pass = (tokenHash: string): Checked<TokenRecord> => {
    const record = findTokenHash(deps.tokens.tokens(), tokenHash);
    return record === undefined || record.revoked || record.scope !== 'relay' ? { ok: false, code: 'bad_token' } : { ok: true, value: record };
  };

  /** The key, when it exists, is granted to the pass's machine and is not being deleted. */
  const grantedKey = (record: TokenRecord, keyref: string): Checked<MetaKey> => {
    const key = deps.meta.snapshot().keys.find((k) => k.keyref === keyref);
    return key !== undefined && key.grants.some((g) => g.machine === record.label) && !deps.deleting(keyref) ? { ok: true, value: key } : { ok: false, code: 'forbidden' };
  };

  /**
   * KBOX-3: only an admin key with a relay profile, and only for a rule of that profile, is ever lent. A key's own allow set,
   * when it has one, narrows the profile's list (an unset one leaves the whole list); it never widens it.
   */
  const lendable = (key: MetaKey, ruleId: string): boolean => {
    if (key.class !== 'admin') return false;
    const profile = profileOf(key.platform);
    if (profile === undefined || !profile.allow.some((r) => r.id === ruleId)) return false;
    return key.allow_rules.length === 0 || key.allow_rules.includes(ruleId);
  };

  /**
   * KBOX-3, KBOX-57: the project a resolve answers and a lend must name. A project-host profile takes the key's stored project and nothing
   * else (never its `projects`), and a key of such a profile with none stored has no place (`unplaced`); any other profile takes none.
   */
  type Placement = { readonly kind: 'placed'; readonly project: string | undefined } | { readonly kind: 'unplaced' };
  const placementOf = (key: MetaKey): Placement => {
    if (profileOf(key.platform)?.origin.kind !== 'project-host') return { kind: 'placed', project: undefined };
    const project = deps.locationOf(key.keyref)?.project;
    return project === undefined ? { kind: 'unplaced' } : { kind: 'placed', project };
  };

  /** A request whose place is not the key's stored one: `forbidden`, with the audit row `location_mismatch` naming the key and the op. */
  const refuseMismatch = (session: LendSession, label: string, keyref: string, op: 'resolve' | 'lend'): void => {
    deps.audit.append({ action: 'lend.refused', subject: keyref, actor: label, at: deps.clock.now(), detail: { op, code: 'location_mismatch' } });
    session.reply(refusalMessage('forbidden'));
  };

  /** What the vault holds for one generation: its forms, nothing (not stored), or a value no form can be built of. */
  type Stored = { readonly kind: 'forms'; readonly forms: readonly Form[] } | { readonly kind: 'absent' } | { readonly kind: 'unbuildable' };

  const formsOfStored = async (keyref: string, gen: number): Promise<Stored> => {
    let lent;
    try {
      lent = deps.vault.lend(keyref, gen);
    } catch (error) {
      if (error instanceof VaultError && error.failure === 'unknown_key') return { kind: 'absent' };
      throw error;
    }
    return lent.use((bytes) => {
      const result = scanForms(Buffer.from(bytes).toString('utf8'));
      return Promise.resolve<Stored>(result.ok ? { kind: 'forms', forms: result.forms } : { kind: 'unbuildable' });
    });
  };
  /** Only built forms are kept: a generation not stored yet, or one that failed, is looked at again the next time. */
  const formsCache = new Map<string, readonly Form[]>();
  const storedForms = async (keyref: string, gen: number): Promise<Stored> => {
    const id = `${keyref}:${gen}`;
    const cached = formsCache.get(id);
    if (cached !== undefined) return { kind: 'forms', forms: cached };
    const stored = await formsOfStored(keyref, gen);
    if (stored.kind === 'forms') formsCache.set(id, stored.forms);
    return stored;
  };

  /** Fail closed (KBOX-14): a key whose current value cannot be scanned is neither lent nor scanned for, and the journal says so. */
  const scannable = async (key: MetaKey): Promise<boolean> => {
    const current = await storedForms(key.keyref, key.gen_current);
    if (current.kind === 'forms') return true;
    deps.journal('forms_unbuildable');
    return false;
  };

  /** The generations of a key whose values may be out: the current one, every `grace` one and every `pending` one (pushed at step 6 of KBOX-51), chosen by status (KBOX-14). Lending reads the current one only. */
  const liveGenerations = (key: MetaKey): readonly number[] => {
    const rows = deps.generations?.(key.keyref);
    if (rows === undefined) return [key.gen_current, key.gen_current - 1].filter((g) => g >= 1);
    return [key.gen_current, ...rows.filter((r) => (r.status === 'grace' || r.status === 'pending') && r.gen !== key.gen_current).map((r) => r.gen)];
  };

  /** Adds the forms of one stored value; a value no form can be built of is journalled, one not stored (yet, or any more) adds nothing. */
  const addForms = async (all: Form[], ref: string, gen: number): Promise<void> => {
    const stored = await storedForms(ref, gen);
    if (stored.kind === 'forms') all.push(...stored.forms);
    else if (stored.kind === 'unbuildable') deps.journal('forms_unbuildable');
  };

  /**
   * The forms of every live value: the current generation of each key and every one that may still work, the minted values, and (KBOX-70)
   * every spare the store lists, read afresh at each scan so a row written or proven since the last one is followed. A spare is read at
   * `spareRef(keyref)` and its `seq`, whether or not its key exists.
   */
  const heldForms = async (): Promise<readonly Form[]> => {
    const all: Form[] = [...deps.minted.forms()];
    for (const key of deps.meta.snapshot().keys) {
      for (const gen of liveGenerations(key)) await addForms(all, key.keyref, gen);
    }
    for (const spare of deps.spares?.() ?? []) await addForms(all, spareRef(spare.keyref), spare.seq);
    return all;
  };

  const runScan = async (session: LendSession, scanner: ResponseScanner): Promise<void> => {
    for (let frame = await session.next(); frame !== undefined; frame = await session.next()) {
      const step = frame.kind === FRAME_BYTES ? scanner.feed(frame.body) : frame.kind === FRAME_END ? scanner.end() : undefined;
      if (step === undefined) return session.reply(refusalMessage('bad_request'));
      session.reply(scanStepMessage(step));
      if (step.kind === 'hit' || frame.kind === FRAME_END) return;
    }
  };

  const writeAudit = (row: RelayAuditRow): void => {
    const { label, keyref, route, ...detail } = row;
    deps.audit.append({ action: 'relay.request', subject: keyref ?? (route === 'grants' ? '/r/_/grants' : 'unmatched'), actor: label ?? 'box', at: deps.clock.now(), detail: { route, ...detail } });
    // KBOX-14: the owner notice follows a hit (a value or a credential shape), not a refused partial or encoded answer.
    if (row.code === 'withheld' && (row.reason === 'value' || row.reason === 'credential')) deps.events.append('box.notice', NOTICE);
  };

  const handle = async (session: LendSession, request: LendRequest): Promise<void> => {
    if (request.op === 'audit') {
      writeAudit(request.row);
      return session.reply(acceptedMessage());
    }
    const record = pass(request.token_hash);
    if (!record.ok) return session.reply(refusalMessage(record.code));
    switch (request.op) {
      case 'resolve': {
        deps.tokens.recordUse(record.value.label, request.network);
        const key = grantedKey(record.value, request.keyref);
        if (!key.ok) return session.reply(refusalMessage(key.code));
        const placed = placementOf(key.value);
        if (placed.kind === 'unplaced') return refuseMismatch(session, record.value.label, request.keyref, 'resolve');
        return session.reply({ ok: 'true', label: record.value.label, platform: key.value.platform, ...(placed.project === undefined ? {} : { project: placed.project }) });
      }
      case 'grants': {
        deps.tokens.recordUse(record.value.label, request.network);
        const grants = deps.meta
          .snapshot()
          .keys.filter((k) => k.class === 'admin' && profileOf(k.platform) !== undefined && k.grants.some((g) => g.machine === record.value.label))
          .map((k) => ({ keyref: k.keyref, platform: k.platform, name: k.name, projects: k.projects }));
        return session.reply({ ok: 'true', machine: record.value.label, grants });
      }
      case 'lend': {
        const key = grantedKey(record.value, request.keyref);
        if (!key.ok || !lendable(key.value, request.rule_id)) return session.reply(refusalMessage('forbidden'));
        // KBOX-57: the place is read again here, so a key re-made elsewhere since the resolve never has its value sent to the earlier host.
        const placed = placementOf(key.value);
        if (placed.kind === 'unplaced' || placed.project !== request.project) return refuseMismatch(session, record.value.label, request.keyref, 'lend');
        if (!(await scannable(key.value))) return session.reply(refusalMessage('forbidden'));
        return deps.vault.lend(key.value.keyref, key.value.gen_current).use((bytes) => {
          session.replyBytes(bytes);
          return Promise.resolve();
        });
      }
      case 'scan': {
        const key = grantedKey(record.value, request.keyref);
        if (!key.ok || !(await scannable(key.value))) return session.reply(refusalMessage('forbidden'));
        const scanner = createResponseScanner(await heldForms(), deps.shapes);
        session.reply(acceptedMessage());
        return runScan(session, scanner);
      }
    }
  };

  return { handle: (session) => handle(session, session.request) };
}
