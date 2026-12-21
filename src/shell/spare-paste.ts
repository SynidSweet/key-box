// KBOX-69: adding spares, the checks of one paste task with several values. Which key may have a pool (`POST /api/spares`), the refusals
// of a whole submit, and each value's own checks in order: the floor and the key's strict shape, kind, duplicate, pool full, the verifier,
// binding (KBOX-72: Anthropic, once its probes are proven) and the store. A value is held or refused alone, by a names-only code; it is never
// echoed. The task itself (its proof, its settling, its records) is the paste flow's (`paste.ts`).
import type { Clock } from '../ports/clock.ts';
import type { ListedSpareKey } from '../ports/issuer.ts';
import type { Vault } from '../ports/vault.ts';
import { matchesShape } from '../pure/class.ts';
import { ApiError, VaultError } from '../pure/errors.ts';
import { hintMatches } from '../pure/key-hint.ts';
import { shapeOfKey } from '../pure/platform-shape.ts';
import { IN_POOL, POOL_MAX, SPARE_MARGIN_MS } from '../pure/spares.ts';
import { anyHeld, checkHeld } from './held-values.ts';
import type { HeldValuesDeps } from './held-values.ts';
import { PASTE_FLOOR_BYTES, askVerifier } from './paste-checks.ts';
import { isPasteSource, kindOfStored, kitFor, verifierFor } from './rotation-ports.ts';
import type { PlatformKit, PlatformSource } from './rotation-ports.ts';
import type { KeyHead, RotationStore } from './rotation-store.ts';
import type { SpareStore } from './spare-store.ts';

/** A value's refusal, in the order its check runs. */
export type SpareRefusal =
  | 'too_short'
  | 'bad_shape'
  | 'wrong_kind'
  | 'duplicate'
  | 'cannot_compare'
  | 'pool_full'
  | 'verifier_rejected'
  | 'verifier_unreachable'
  | 'reserved_name'
  | 'expires_soon'
  | 'key_deleting'
  | 'store_failed';

/** One value's outcome: held (bound, or `unbound`: held live with no platform key id) or refused with its code. */
export type ValueOutcome = { readonly outcome: 'held'; readonly code?: 'unbound' } | { readonly outcome: 'refused'; readonly code: SpareRefusal };

export interface SparePasteDeps {
  readonly store: Pick<RotationStore, 'key' | 'keyInfo' | 'keys' | 'gens'>;
  readonly spares: Pick<SpareStore, 'insert' | 'list'>;
  readonly vault: Pick<Vault, 'lend' | 'generations'>;
  readonly source: PlatformSource;
  readonly clock: Clock;
  /** KBOX-62: the key has an open deletion or a pending `delete_key`. */
  readonly deleting: (keyref: string) => boolean;
  /** A fixed code for the journal when a held value cannot be read; never a value. */
  readonly journal?: (code: string) => void;
}

export interface SparePaste {
  /** `POST /api/spares`, in its order: `not_found`; then `rejected` `no_pool`, `pool_class`, `no_verifier`, `key_deleting` or `pool_full`. */
  openRefusal(keyref: string): ApiError | undefined;
  /** A submit, after its proof and before any value: the key is gone (`not_found`), being deleted (`rejected` `key_deleting`) or no longer `admin` (`rejected` `pool_class`). */
  submitRefusal(keyref: string): ApiError | undefined;
  /**
   * One value of a submit through every check, then held or refused. `earlier` are the submit's values before it. Throws only for its own
   * step failure (a master that cannot be read inside `SpareControl`, KBOX-72), never relabelled as an outcome.
   */
  check(keyref: string, pasteId: string, value: string, earlier: readonly string[]): Promise<ValueOutcome>;
  /** The key's spares in the pool (`held`, `settling` or `claimed`). */
  inPool(keyref: string): number;
  /** How many spares this task has held, whatever has become of them since. */
  heldBy(keyref: string, pasteId: string): number;
}

/** What binding found for a value: a platform key to bind it to, nothing it can tell apart (unbound), or a refusal of the value. */
type Binding = { readonly kind: 'bound'; readonly key: ListedSpareKey } | { readonly kind: 'unbound' } | { readonly kind: 'refused'; readonly code: 'reserved_name' | 'expires_soon' };
const UNBOUND: Binding = { kind: 'unbound' };

/** The name prefix reconcile reads as the box's own key (`src/shell/reconcile.ts`). */
const RESERVED_PREFIX = 'kbox_';
/** An id the adapter would refuse to put in a path (`segment`): a status call on it could never be made, so it is never bound. */
const addressable = (id: string): boolean => id !== '' && id !== '.' && id !== '..';

const refusedWith = (code: SpareRefusal): ValueOutcome => ({ outcome: 'refused', code });
const HELD: ValueOutcome = { outcome: 'held' };
const HELD_UNBOUND: ValueOutcome = { outcome: 'held', code: 'unbound' };
const utf8 = (text: string): Uint8Array => Uint8Array.from(Buffer.from(text, 'utf8'));

export function createSparePaste(deps: SparePasteDeps): SparePaste {
  const { store, source } = deps;
  const held: HeldValuesDeps = { store, vault: deps.vault, ...(deps.journal === undefined ? {} : { journal: deps.journal }) };
  const inPool = (keyref: string): number => deps.spares.list(keyref).filter((s) => IN_POOL.includes(s.status)).length;
  const verifierOf = (head: KeyHead) => verifierFor(kitFor(source, head), kindOfStored(store.keyInfo(head.keyref)));

  /**
   * Store sections run one at a time: a section's awaited checks (the reverse check, the second duplicate check) and its synchronous insert
   * are never interleaved with another submit's, so two submits cannot both pass a check that only one of them may pass.
   */
  let tail: Promise<void> = Promise.resolve();
  const oneAtATime = <T>(work: () => Promise<T>): Promise<T> => {
    const run = tail.then(work);
    // The chain only orders the sections; each caller still gets its own section's result or throw through `run`.
    tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };

  /** Check 3, asked again in the store section: `undefined` when the value is held nowhere. */
  const duplicateOf = async (platform: string, value: string, earlier: readonly string[]): Promise<SpareRefusal | undefined> => {
    const bytes = utf8(value);
    const extra = earlier.map(utf8);
    try {
      const verdict = await checkHeld(held, { platform, value: bytes, extra });
      return verdict === 'duplicate' ? 'duplicate' : verdict === 'unreadable' ? 'cannot_compare' : undefined;
    } finally {
      bytes.fill(0);
      for (const e of extra) e.fill(0);
    }
  };

  /** Step 6 up to the listing's one match (awaited outside the store section): only on an entry that may bind, with a unique master and a complete listing. */
  const candidateOf = async (kit: PlatformKit, head: KeyHead, value: string): Promise<ListedSpareKey | undefined> => {
    if (kit.spares === undefined || kit.bindsSpares !== true) return undefined;
    const info = store.keyInfo(head.keyref);
    if (info === undefined) return undefined;
    const master = source.master(head.platform, info.location, info.scopeItems);
    if (!master.ok) return undefined;
    // A throw here is the master store failing inside `Lent.use` (KBOX-72): this step's own failure, so it propagates.
    const listing = await kit.spares.listAll(master.value);
    if (!listing.complete) return undefined;
    const [only, second] = listing.keys.filter((k) => hintMatches(k.hint, value));
    return only !== undefined && second === undefined && addressable(only.id) ? only : undefined;
  };

  /** The rest of step 6, inside the store section: two-way uniqueness against every value the vault holds for the platform, the name, the expiry. */
  const bindingOf = async (head: KeyHead, candidate: ListedSpareKey | undefined): Promise<Binding> => {
    if (candidate === undefined) return UNBOUND;
    const reverse = await anyHeld(held, head.platform, (stored) => hintMatches(candidate.hint, Buffer.from(stored).toString('utf8')));
    if (reverse !== 'none') return UNBOUND;
    if (candidate.name.startsWith(RESERVED_PREFIX)) return { kind: 'refused', code: 'reserved_name' };
    if (candidate.expiresAt !== null && candidate.expiresAt < deps.clock.now() + head.graceHours * 3600_000 + SPARE_MARGIN_MS) return { kind: 'refused', code: 'expires_soon' };
    return { kind: 'bound', key: candidate };
  };

  /**
   * Step 7, synchronous from the whole-submit refusals to the file: no `await` between them, so a deletion opened meanwhile (whose open kills the
   * key's live spares) cannot gain this one, and the pool cannot pass POOL_MAX. The row first, then the file (KBOX-68).
   */
  const storeNow = (keyref: string, pasteId: string, value: string, binding: Extract<Binding, { kind: 'bound' | 'unbound' }>): ValueOutcome => {
    if (store.key(keyref) === undefined || deps.deleting(keyref)) return refusedWith('key_deleting');
    // The pool limit itself is the store's: its insert counts the live spares and refuses `pool_full` in the row's own transaction.
    const bytes = utf8(value);
    try {
      const bound = binding.kind === 'bound' ? { platformKeyId: binding.key.id, ...(binding.key.expiresAt === null ? {} : { expiresAt: binding.key.expiresAt }) } : {};
      try {
        deps.spares.insert({ keyref, value: bytes, pasteId, platformState: 'active', ...bound });
        return binding.kind === 'bound' ? HELD : HELD_UNBOUND;
      } catch (error) {
        // Another live spare already holds that platform key: the value cannot be told apart from it, so it is held unbound.
        if (!(error instanceof ApiError && error.code === 'conflict' && error.detail !== undefined && 'code' in error.detail && error.detail.code === 'spare_id_live')) throw error;
        deps.spares.insert({ keyref, value: bytes, pasteId, platformState: 'active' });
        return HELD_UNBOUND;
      }
    } catch (error) {
      if (error instanceof ApiError && error.code === 'rejected' && error.detail !== undefined && 'code' in error.detail && error.detail.code === 'pool_full') return refusedWith('pool_full');
      // The store deleted the row when the vault write failed (KBOX-68).
      if (error instanceof VaultError) return refusedWith('store_failed');
      throw error;
    } finally {
      bytes.fill(0);
    }
  };

  return {
    openRefusal(keyref) {
      const head = store.key(keyref);
      if (head === undefined) return new ApiError('not_found');
      if (!isPasteSource(source, head)) return new ApiError('rejected', 'no_pool');
      if (head.class !== 'admin') return new ApiError('rejected', 'pool_class');
      if (verifierOf(head) === undefined) return new ApiError('rejected', 'no_verifier');
      if (deps.deleting(keyref)) return new ApiError('rejected', 'key_deleting');
      if (inPool(keyref) >= POOL_MAX) return new ApiError('rejected', 'pool_full');
      return undefined;
    },

    submitRefusal(keyref) {
      const head = store.key(keyref);
      if (head === undefined) return new ApiError('not_found');
      if (deps.deleting(keyref)) return new ApiError('rejected', 'key_deleting');
      // A key demoted since the task opened has no pool: its spares would never be taken.
      if (head.class !== 'admin') return new ApiError('rejected', 'pool_class');
      return undefined;
    },

    async check(keyref, pasteId, value, earlier) {
      const head = store.key(keyref);
      if (head === undefined) return refusedWith('key_deleting');
      const kit = kitFor(source, head);
      const kind = kindOfStored(store.keyInfo(keyref));
      const shape = shapeOfKey(kit, kind);
      const verifier = verifierOf(head);
      // The task was opened for a key with a verifier and a shape; a registry without them now can check no value.
      if (kit === undefined || shape === undefined || verifier === undefined) throw new ApiError('rejected', 'no_verifier');
      if (Buffer.byteLength(value, 'utf8') < PASTE_FLOOR_BYTES) return refusedWith('too_short');
      if (!matchesShape(shape, value)) return refusedWith('bad_shape');
      // A spare of an admin key is never a master value, which would then be pushed to app destinations (revision 8).
      if (kit.valueIsMaster !== undefined && kit.valueIsMaster(value) !== (head.class === 'master')) return refusedWith('wrong_kind');
      const duplicate = await duplicateOf(head.platform, value, earlier);
      if (duplicate !== undefined) return refusedWith(duplicate);
      if (inPool(keyref) >= POOL_MAX) return refusedWith('pool_full');
      const verdict = await askVerifier(source, verifier, { platform: head.platform, at: kind.at, hint: store.keyInfo(keyref)?.verifyHint, kind }, value);
      if (verdict !== 'ok') return refusedWith(verdict === 'rejected' ? 'verifier_rejected' : 'verifier_unreachable');
      const candidate = await candidateOf(kit, head, value);
      // The verifier and the listing were awaited: another submit or a deletion may have run meanwhile, so the store section asks again.
      return oneAtATime(async () => {
        const binding = await bindingOf(head, candidate);
        if (binding.kind === 'refused') return refusedWith(binding.code);
        const again = await duplicateOf(head.platform, value, earlier);
        if (again !== undefined) return refusedWith(again);
        return storeNow(keyref, pasteId, value, binding);
      });
    },

    inPool,
    heldBy: (keyref, pasteId) => deps.spares.list(keyref).filter((s) => s.pasteId === pasteId).length,
  };
}
