// KBOX-72: the Anthropic organization key routes as the spare control uses them (list every status, update one key's status), in two forms
// that the same port contract (`test/contracts/spare-control.contract.ts`) holds to the same answers:
//  - `fakeKeysAdminApi`: a loopback HTTP platform, for the adapter. Every update outcome is scriptable by status, body and cut connection.
//  - `FakeSpareControl`: the port itself, in memory, for the units that build on it (the settle job, paste binding). Every outcome scriptable.
// ASSUMED (UNVERIFIED): `expires_at` is null or RFC 3339, and `inactive` to `active` is accepted (anthropic.key-expires-at, anthropic.key-reactivate).
import type { ListedSpareKey, SpareControl, SpareListing, SpareStatusOutcome } from '../../src/ports/issuer.ts';
import type { Lent } from '../../src/ports/types.ts';
import { json, loopback } from './loopback.ts';
import type { Loopback, Teardown } from './loopback.ts';

export type FakeSpareKeyStatus = 'active' | 'inactive' | 'archived' | 'expired';

/** One key of the fake platform. `expiresAt`: epoch milliseconds, or null for no expiry. */
export interface FakeSpareKey {
  readonly id: string;
  readonly name: string;
  readonly hint: string;
  status: FakeSpareKeyStatus;
  readonly expiresAt: number | null;
}

const asKey = (k: FakeSpareKey): ListedSpareKey => ({ id: k.id, name: k.name, status: k.status, hint: k.hint, expiresAt: k.expiresAt });

// --- the HTTP platform -------------------------------------------------------------------------------------------------------------

/** What the update route answers for one key instead of its honest answer: a status and a raw body, or a cut connection. */
export type ScriptedAnswer = { readonly status: number; readonly body: string } | 'cut';

export interface FakeKeysAdminApi extends Loopback {
  readonly keys: Map<string, FakeSpareKey>;
  /** The admin key values the platform accepts (anything else: 401). */
  readonly admins: Set<string>;
  /** Every request answered: method and path with query. */
  readonly log: string[];
  /** The update route answers `answer` for this key id, every time, whatever the body. */
  script(id: string, answer: ScriptedAnswer): void;
  /** From the n-th list page on (counted from this call) the list route answers 500. */
  failPagesFrom(n: number): void;
  /** The list route answers 200 with this raw text (an unparsable or malformed body). */
  listBody(raw: string | undefined): void;
}

export async function fakeKeysAdminApi(t: Teardown): Promise<FakeKeysAdminApi> {
  const keys = new Map<string, FakeSpareKey>();
  const admins = new Set<string>();
  const log: string[] = [];
  const scripted = new Map<string, ScriptedAnswer>();
  const state = { pages: 0, failFromPage: undefined as number | undefined, rawList: undefined as string | undefined };
  const listed = (k: FakeSpareKey): Record<string, unknown> => ({ id: k.id, name: k.name, status: k.status, partial_key_hint: k.hint, expires_at: k.expiresAt === null ? null : new Date(k.expiresAt).toISOString(), type: 'api_key' });
  const server = await loopback(t, (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://platform');
    log.push(`${req.method ?? ''} ${url.pathname}${url.search}`);
    const presented = req.headers['x-api-key'];
    if (typeof presented !== 'string' || !admins.has(presented)) return json(res, 401, { type: 'error', error: { type: 'authentication_error', message: 'invalid x-api-key' } });
    if (url.pathname === '/v1/organizations/api_keys' && req.method === 'GET') {
      state.pages += 1;
      if (state.failFromPage !== undefined && state.pages >= state.failFromPage) return json(res, 500, { type: 'error', error: { type: 'api_error', message: 'boom' } });
      if (state.rawList !== undefined) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(state.rawList);
        return;
      }
      const limit = Number(url.searchParams.get('limit') ?? '20');
      const after = url.searchParams.get('after_id');
      const all = [...keys.values()];
      const start = after === null ? 0 : all.findIndex((k) => k.id === after) + 1;
      const page = all.slice(start, start + limit);
      return json(res, 200, { data: page.map(listed), has_more: start + limit < all.length, first_id: page[0]?.id ?? null, last_id: page[page.length - 1]?.id ?? null });
    }
    const prefix = '/v1/organizations/api_keys/';
    if (req.method !== 'POST' || !url.pathname.startsWith(prefix)) return json(res, 404, { type: 'error', error: { type: 'not_found_error', message: 'not found' } });
    const id = decodeURIComponent(url.pathname.slice(prefix.length));
    const answer = scripted.get(id);
    if (answer === 'cut') {
      req.socket.destroy();
      return;
    }
    if (answer !== undefined) {
      res.writeHead(answer.status, { 'content-type': 'application/json' });
      res.end(answer.body);
      return;
    }
    const target = keys.get(id);
    if (target === undefined) return json(res, 404, { type: 'error', error: { type: 'not_found_error', message: 'no such key' } });
    const wanted = (JSON.parse(body) as { status?: string }).status;
    if (wanted !== 'active' && wanted !== 'inactive' && wanted !== 'archived') return json(res, 400, { type: 'error', error: { type: 'invalid_request_error', message: 'bad status' } });
    target.status = wanted;
    return json(res, 200, listed(target));
  });
  return Object.assign(server, {
    keys,
    admins,
    log,
    script(id: string, answer: ScriptedAnswer): void {
      scripted.set(id, answer);
    },
    failPagesFrom(n: number): void {
      state.failFromPage = n;
      state.pages = 0;
    },
    listBody(raw: string | undefined): void {
      state.rawList = raw;
    },
  });
}

// --- the port, in memory -----------------------------------------------------------------------------------------------------------

/** The port as the units above it see it. Outcomes it was told to give come first (one per call, per key id); then it answers honestly. */
export class FakeSpareControl implements SpareControl {
  readonly bindsWith: readonly string[];
  readonly holdsInactive: readonly string[];
  readonly keys = new Map<string, FakeSpareKey>();
  /** The master values it accepts, as text. */
  readonly masters = new Set<string>();
  /** Every `setStatus` call, in order. */
  readonly calls: { readonly id: string; readonly to: 'active' | 'inactive' }[] = [];
  down = false;
  readonly #told = new Map<string, SpareStatusOutcome[]>();
  #listsComplete = true;

  constructor(probes: { readonly bindsWith: readonly string[]; readonly holdsInactive: readonly string[] }) {
    this.bindsWith = probes.bindsWith;
    this.holdsInactive = probes.holdsInactive;
  }

  /** The next `setStatus` for `id` answers `outcome` (and changes nothing), then the one after that, in order. */
  tell(id: string, ...outcomes: SpareStatusOutcome[]): void {
    this.#told.set(id, [...(this.#told.get(id) ?? []), ...outcomes]);
  }

  /** Every `listAll` from now on says it is not complete (a page that could not be read), with the keys read so far. */
  listIncomplete(): void {
    this.#listsComplete = false;
  }

  async listAll(master: Lent): Promise<SpareListing> {
    if (this.down || !(await this.#accepts(master))) return { complete: false, keys: [] };
    return { complete: this.#listsComplete, keys: [...this.keys.values()].map(asKey) };
  }

  async setStatus(id: string, to: 'active' | 'inactive', master: Lent): Promise<SpareStatusOutcome> {
    this.calls.push({ id, to });
    if (this.down) return 'unreachable';
    if (!(await this.#accepts(master))) return 'master_refused';
    const told = this.#told.get(id)?.shift();
    if (told !== undefined) return told;
    const key = this.keys.get(id);
    if (key === undefined) return 'absent';
    key.status = to;
    return 'done';
  }

  #accepts(master: Lent): Promise<boolean> {
    return master.use((bytes) => Promise.resolve(this.masters.has(Buffer.from(bytes).toString('utf8'))));
  }
}
