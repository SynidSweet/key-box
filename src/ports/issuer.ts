import type { KeyClass, KeyLocation, KeyShape, Lent, PlatformId, PlatformKeyId, Scope, ScopeSchema } from './types.ts';

export interface IssuerCapabilities {
  readonly create: 'api' | 'paste';
  readonly revoke: 'api' | 'paste';
  /** Can the master create its own successor. */
  readonly selfRotate: boolean;
  /** Can old and new be valid at once (false: a database password). */
  readonly overlap: boolean;
  /**
   * Can the platform take a value the box chose (`Issuer.set`): what an `overlap: false` platform needs, so a failed run can set the old
   * value back (design §5.2). An `overlap: false` platform without it is refused at configuration (`overlap_needs_set`).
   */
  readonly set: 'api' | 'none';
  /** The value is only in the create response. */
  readonly revealOnce: boolean;
  readonly scopeSchema: ScopeSchema;
  readonly shape: KeyShape;
  /** The class of a key with this scope at this location (KBOX-57: the shell takes the higher of this and the class at `{}`). */
  classify(scope: Scope, at: KeyLocation): KeyClass;
  /**
   * KBOX-58: the shape of a key of another kind than `shape` (a Supabase personal access token), by its stored scope and location; undefined:
   * `shape`. Pure; never sees a value or a class.
   */
  shapeFor?(scope: Scope, at: KeyLocation): KeyShape | undefined;
}

/** KBOX-58: what a verifier's reach and a key's shape are read from: the key's stored scope items and location, never its value or class. */
export interface KeyKind {
  readonly scopeItems: readonly string[];
  readonly at: KeyLocation;
}

export interface IssueRequest {
  readonly scope: Scope;
  /** The key's one stored location (KBOX-57): the only place the issuer reads where to make the key. */
  readonly at: KeyLocation;
}

export interface IssuedKey {
  readonly value: Lent;
  readonly platformKeyId: PlatformKeyId;
  readonly expiresAt?: number;
  /** Where the platform says it made the key, from its answer, never copied from the request; left out only when the answer names no place. */
  readonly location?: KeyLocation;
}

/** A platform that can create keys. */
export interface Issuer {
  readonly platform: PlatformId;
  capabilities(): IssuerCapabilities;
  issue(req: IssueRequest, intentName: string, master: Lent): Promise<IssuedKey>;
  /** A 404 is 'absent' and is not proof: the orchestrator confirms. */
  revoke(id: PlatformKeyId, master: Lent): Promise<'revoked' | 'absent'>;
  /**
   * Present exactly when `capabilities().set` is `api`: sets the platform's one credential at `at` to `value`; the value it held before stops
   * working. "Make it so": safe to repeat.
   */
  set?(value: Lent, at: KeyLocation, master: Lent): Promise<void>;
}

export interface PlatformKeyInfo {
  readonly platformKeyId: PlatformKeyId;
  readonly name: string;
  /** Where the platform holds it, when the platform has regions or projects (KBOX-51: a revoke is confirmed against this). */
  readonly location?: KeyLocation;
  /** The platform holds the key switched off: it grants nothing (KBOX-51 counts it as dead). */
  readonly disabled?: true;
}

/** The keys a platform holds at one location, and whether the lister read every page of them. */
export interface KeyListing {
  /** False when any page could not be read: absence from an incomplete listing proves nothing. */
  readonly complete: boolean;
  /** The location the listing is of, as the platform answered it. */
  readonly at: KeyLocation;
  readonly keys: readonly PlatformKeyInfo[];
}

/** Required when `revealOnce` is true. */
export interface KeyLister {
  /**
   * Every key the master can see (reconcile's sweep for `kbox_` names). Absent on a platform no one master sees whole (Google: a master sees
   * the projects it is an admin in): reconcile then lists each distinct stored location of the platform's keys with `listAt` (KBOX-51).
   */
  list?(master: Lent): Promise<PlatformKeyInfo[]>;
  /** The keys at one location (region and project), saying whether the listing is complete: what confirms a revoke (KBOX-51 step 10). */
  listAt(at: KeyLocation, master: Lent): Promise<KeyListing>;
}

export interface VerifyTarget {
  readonly platform: PlatformId;
  /** The generation's recorded location (KBOX-57): what the platform answered when it made the key, else the key's stored one. */
  readonly at: KeyLocation;
  /** The read call the owner chose for this key from the entry's `verifyHints` (KBOX-40); none: the verifier's own order. */
  readonly hint?: string;
  /**
   * KBOX-58: the platform's master core chose for the key (KBOX-57), lent; present only for a verifier that declares `needsMaster`, and only when
   * the master was chosen. Built by one function (`verifyTargetOf`, src/shell/rotation-ports.ts); no other verifier is ever handed one.
   */
  readonly master?: Lent;
}

export interface Verifier {
  verify(key: Lent, target: VerifyTarget): Promise<'ok' | 'rejected' | 'unreachable'>;
  /**
   * KBOX-58: this call reaches its platform with a token minted from the platform's master (Google's key lookup), so core hands it the master
   * chosen for the key (`VerifyTarget.master`). Absent: it is never handed one.
   */
  readonly needsMaster?: true;
  /**
   * KBOX-58: whether this call can test a key with this stored scope and location. Absent: every key of the platform. Pure; never sees a value or
   * a class. Read only through `verifierFor` (src/shell/rotation-ports.ts).
   */
  appliesTo?(scope: Scope, at: KeyLocation): boolean;
  /**
   * KBOX-62: the HTTP status the platform answered the same read call with; throws when no answer came. Only an entry's `revokedEvidence`
   * gives a status meaning ("revoked"); `verify`'s own mapping is not that evidence. Read only through `verifierFor`.
   */
  answerStatus?(key: Lent, target: VerifyTarget): Promise<number>;
}

export interface PasteRequest {
  readonly platform: PlatformId;
  readonly name: string;
}

export type PasteTaskId = string;

export interface PasteSource {
  open(req: PasteRequest): Promise<PasteTaskId>;
}

/**
 * KBOX-57: proves a host-naming location before a key is proposed: asks the platform, with the master chosen for the key, whether it can see
 * that place. `unseen` when it cannot; any other answer (a 401, a 5xx) or a failed call throws.
 */
export interface LocationProver {
  prove(at: KeyLocation, master: Lent): Promise<'seen' | 'unseen'>;
}

/**
 * KBOX-51 step 10 for a pasted generation (no platform key id): finds the live key whose value is `old`, at the key's location, and ends it
 * with the master. `absent` when none matches. Throws on ambiguity or failure; the caller never takes either as proof of death, only the
 * verifier rejecting `old` is.
 */
export interface Retirer {
  retire(old: Lent, at: KeyLocation, master: Lent): Promise<'retired' | 'absent'>;
}

/** A probe id (KBOX-42): an entry's `unverified` list names the ones `docs/probes/<platform>.md` still marks STILL UNVERIFIED. */
export type ProbeId = string;

/** A key's status as the platform lists it. `expired` is read-only: the platform sets it, the box never can. */
export type ListedSpareStatus = 'active' | 'inactive' | 'archived' | 'expired';

/** A key as `SpareControl.listAll` shows it: never the secret, only a hint at its start and end. `expiresAt`: epoch milliseconds, null for no expiry. */
export interface ListedSpareKey {
  readonly id: PlatformKeyId;
  readonly name: string;
  readonly status: ListedSpareStatus;
  readonly hint: string | undefined;
  readonly expiresAt: number | null;
}

/** Every key of the organization in any status. `complete: false`: some page could not be read, so absence from `keys` proves nothing. */
export interface SpareListing {
  readonly complete: boolean;
  readonly keys: readonly ListedSpareKey[];
}

/**
 * What a status change at the platform came to (KBOX-72), from the HTTP status alone: `done` (taken; the caller still checks it with the
 * verifier), `absent` (the platform holds no such key), `refused` (the platform understood and said no), `master_refused` (the master was
 * refused, or cannot be sent), `unreachable` (no usable answer, or one that says nothing certain: never proof against the spare).
 */
export type SpareStatusOutcome = 'done' | 'absent' | 'refused' | 'master_refused' | 'unreachable';

/**
 * KBOX-72: the control of spare keys at a platform that can list its keys and switch them on and off (Anthropic). No member throws a platform failure: every
 * failure of the platform or of the call to it is an answer of its closed type. A failure to read the master itself (`Lent.use` throwing) is
 * not a platform answer and is not mapped to one: it rejects.
 */
export interface SpareControl {
  /** Every key the master sees, any status; any failure, an unparsable body included, is `complete: false`. */
  listAll(master: Lent): Promise<SpareListing>;
  setStatus(id: PlatformKeyId, to: 'active' | 'inactive', master: Lent): Promise<SpareStatusOutcome>;
  /** The probes that must be proven for the box to bind a spare to a platform key (KBOX-69 step 6, KBOX-73's rebind). */
  readonly bindsWith: readonly ProbeId[];
  /** The probes that must be proven for the box to keep spares inactive: those of `bindsWith` and the ones that prove the switch works. */
  readonly holdsInactive: readonly ProbeId[];
}
