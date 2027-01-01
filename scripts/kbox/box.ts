// The machine API as `kbox` calls it: each call gives its value or one of the three failures, told apart: nothing was sent; the answer
// was lost after sending (or could not be read as the box's), so the box may have acted; or the box refused, with its code.
import type { Action } from '../../src/pure/actions.ts';
import { readAddedKey, readEnrolled, readError, readEvents, readFacts, readMeta, readProposed, readUpdate } from './answers.ts';
import type { BoxError, Reader } from './answers.ts';
import type { Exchange, Sending, Transport } from './transport.ts';

export type Failure = { readonly kind: 'not_sent'; readonly why: string } | { readonly kind: 'lost'; readonly why: string } | ({ readonly kind: 'refused' } & BoxError);
export type Reply<T> = { readonly kind: 'ok'; readonly value: T } | Failure;

const ANSWER_MS = 30_000;
/** A key made at once waits for its platform. */
const KEY_MS = 120_000;
/** The box holds an event poll for 25 seconds. */
const POLL_MS = 35_000;
/** The box downloads new pinned binaries before it answers, each within 10 minutes. */
const UPDATE_MS = 25 * 60_000;

function parsed<T>(exchange: Exchange, read: Reader<T>): Reply<T> {
  if (exchange.kind !== 'answer') return exchange;
  const { status, version, body } = exchange;
  const unreadable: Failure = { kind: 'lost', why: `HTTP ${status}, not an answer of the box that can be read` };
  if (version !== '1') return unreadable;
  let json: unknown;
  try {
    json = JSON.parse(body.toString('utf8'));
  } catch {
    return unreadable;
  }
  if (status >= 200 && status < 300) {
    const value = read(json);
    return value === undefined ? unreadable : { kind: 'ok', value };
  }
  const error = readError(json);
  return error === undefined ? unreadable : { kind: 'refused', ...error };
}

export function boxAt(origin: string, send: Transport, token: string) {
  const call = async <T>(sending: Omit<Sending, 'origin'>, read: Reader<T>): Promise<Reply<T>> => parsed(await send({ origin, ...sending }), read);
  const get = <T>(path: string, read: Reader<T>, idleMs = ANSWER_MS): Promise<Reply<T>> => call({ method: 'GET', path, token, idleMs }, read);
  const post = <T>(path: string, json: unknown, read: Reader<T>, idleMs = ANSWER_MS): Promise<Reply<T>> =>
    call({ method: 'POST', path, token, body: Buffer.from(JSON.stringify(json)), type: 'application/json', idleMs }, read);

  return {
    /** The one call with no bearer token: the box learns only the token's SHA-256. */
    enrol: (tokenSha256: string, label: string) =>
      call({ method: 'POST', path: '/api/enrol', body: Buffer.from(JSON.stringify({ token_sha256: tokenSha256, label, scope: 'control' })), type: 'application/json', idleMs: ANSWER_MS }, readEnrolled),
    meta: () => get('/api/meta', readMeta),
    facts: () => get('/api/bootstrap-facts', readFacts),
    addKey: (body: object) => post('/api/keys', body, readAddedKey, KEY_MS),
    propose: (action: Action) => post('/api/proposals', { action }, readProposed),
    update: (tar: Uint8Array, commit: string) => call({ method: 'POST', path: `/api/updates?commit=${commit}`, token, body: tar, type: 'application/x-tar', idleMs: UPDATE_MS }, readUpdate),
    events: (since: number, epoch: string) => get(`/api/events?${new URLSearchParams({ since: String(since), epoch }).toString()}`, readEvents, POLL_MS),
  };
}

export type Box = ReturnType<typeof boxAt>;
