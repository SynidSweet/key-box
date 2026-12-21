// KBOX-72: the Anthropic spare control, over the admin key. Lists every key in any status and sets one key `active` or `inactive`. No member throws
// a platform failure (a master that cannot be read rejects); the outcome of a status change comes from the HTTP status alone, never from the body
// (every `done` is followed by a verifier check).
import type { AdapterHttp } from '../../ports/http.ts';
import type { ListedSpareKey, ListedSpareStatus, SpareControl, SpareListing, SpareStatusOutcome } from '../../ports/issuer.ts';
import type { Lent } from '../../ports/types.ts';
import { call, segment } from './call.ts';
import { AnthropicError } from './errors.ts';
import { DEFAULT_PAGE_SIZE, readKeys } from './keys.ts';
import type { ListedKey } from './keys.ts';

/** UNVERIFIED (anthropic.key-formats, anthropic.key-list-status-filter, anthropic.key-expires-at): what binding a spare to a platform key rests on. */
const BINDS_WITH = ['anthropic.key-formats', 'anthropic.key-list-status-filter', 'anthropic.key-expires-at'] as const;
/** UNVERIFIED (anthropic.key-reactivate, anthropic.key-inactive-refused, anthropic.key-retire-statuses): that an inactive key is refused and can be switched on again. */
const HOLDS_INACTIVE = [...BINDS_WITH, 'anthropic.key-reactivate', 'anthropic.key-inactive-refused', 'anthropic.key-retire-statuses'] as const;

const STATUSES: readonly ListedSpareStatus[] = ['active', 'inactive', 'archived', 'expired'];
const RFC_3339 = /^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/;

const statusOf = (raw: string): ListedSpareStatus | undefined => STATUSES.find((s) => s === raw);

/** `expires_at` as epoch milliseconds, null for no expiry; `undefined` when it is absent or not RFC 3339 (the listing is then not trusted). */
function expiryOf(raw: string | null | undefined): number | null | undefined {
  if (raw === null) return null;
  if (raw === undefined || !RFC_3339.test(raw)) return undefined;
  const at = Date.parse(raw.toUpperCase());
  return Number.isNaN(at) ? undefined : at;
}

/** One listed key as the port shows it, or `undefined` when its status or expiry is not one the box knows. */
function spareKeyOf(key: ListedKey): ListedSpareKey | undefined {
  const status = statusOf(key.status);
  const expiresAt = expiryOf(key.expiresAt);
  return status === undefined || expiresAt === undefined ? undefined : { id: key.id, name: key.name, status, hint: key.hint, expiresAt };
}

const NOT_LISTED: SpareListing = { complete: false, keys: [] };

/** The outcome of an update answered with `status`: a 200 whatever the body, and an unknown status says nothing certain (`unreachable`). */
function outcomeOf(status: number): SpareStatusOutcome {
  if (status === 200) return 'done';
  if (status === 404) return 'absent';
  if (status === 400 || status === 409 || status === 422) return 'refused';
  if (status === 401 || status === 403) return 'master_refused';
  return 'unreachable';
}

export function createAnthropicSpares(deps: { readonly http: AdapterHttp }): SpareControl {
  const { http } = deps;
  return {
    bindsWith: BINDS_WITH,
    holdsInactive: HOLDS_INACTIVE,

    async listAll(master: Lent): Promise<SpareListing> {
      try {
        const pages = await readKeys(http, master, { pageSize: DEFAULT_PAGE_SIZE });
        const keys = pages.keys.map(spareKeyOf);
        // one key the box cannot read makes the whole listing untrusted: a spare it cannot place must not look absent
        if (keys.some((k) => k === undefined)) return NOT_LISTED;
        return { complete: pages.complete, keys: keys.filter((k): k is ListedSpareKey => k !== undefined) };
      } catch (error) {
        if (error instanceof AnthropicError) return NOT_LISTED;
        throw error;
      }
    },

    async setStatus(id, to, master): Promise<SpareStatusOutcome> {
      try {
        const answer = await call(http, master, 'POST', `/v1/organizations/api_keys/${segment(id)}`, { status: to });
        return answer === undefined ? 'master_refused' : outcomeOf(answer.status);
      } catch (error) {
        if (!(error instanceof AnthropicError)) throw error;
        // An id that cannot be a path segment is not sent and is `refused`: under KBOX-71 (c) that ends the spare `dead` and (b) takes the next
        // one, and in settle step 2 it returns the spare to `held`; `unreachable` would pick the same unaddressable spare on every retry and stall
        // the pool. Any other failure says nothing certain about the key.
        return error.code === 'bad_answer' ? 'refused' : 'unreachable';
      }
    },
  };
}
