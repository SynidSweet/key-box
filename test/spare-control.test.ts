// KBOX-72: the Anthropic spare control (`entry.spares`): the closed answers of `setStatus` by HTTP status alone, the listing that never
// throws, the probe ids it names, and the fake held to the same port contract as the adapter.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { AdapterHttp, HttpRequest, HttpResponse } from '../src/ports/http.ts';
import { HttpTransportError } from '../src/ports/http.ts';
import type { SpareControl, SpareStatusOutcome } from '../src/ports/issuer.ts';
import type { Lent } from '../src/ports/types.ts';
import { AUDIT_SCHEMAS } from '../src/pure/schemas.ts';
import { createAnthropicEntry } from '../src/platforms/anthropic/index.ts';
import { ANTHROPIC_ADMIN_PREFIX } from '../src/platforms/anthropic/shape.ts';
import { checkRegistry } from '../src/pure/profile.ts';
import { createStripeEntry } from '../src/platforms/stripe/index.ts';
import { spareControlContract } from './contracts/spare-control.contract.ts';
import { FakeSpareControl, fakeKeysAdminApi } from './fakes/anthropic-keys-admin.ts';
import { adapterHttpTo, lent } from './kit/index.ts';

const MASTER = `${ANTHROPIC_ADMIN_PREFIX}${'k'.repeat(30)}-master`;
const OTHER = `${ANTHROPIC_ADMIN_PREFIX}${'k'.repeat(30)}-other`;
const master = lent(Buffer.from(MASTER), 'test:master');
const ID = 'apikey_spare0001';

const BINDS = ['anthropic.key-formats', 'anthropic.key-list-status-filter', 'anthropic.key-expires-at'];
const HOLDS = [...BINDS, 'anthropic.key-reactivate', 'anthropic.key-inactive-refused', 'anthropic.key-retire-statuses'];

function sparesOf(http: AdapterHttp): SpareControl {
  const spares = createAnthropicEntry({ http }).spares;
  if (spares === undefined) throw new RangeError('the Anthropic entry declares no spares');
  return spares;
}

/** An adapter port that answers every call with one status and body, and keeps what it was sent. */
function answering(status: number, body = '{}'): AdapterHttp & { readonly sent: HttpRequest[] } {
  const sent: HttpRequest[] = [];
  return {
    sent,
    request(req: HttpRequest): Promise<HttpResponse> {
      sent.push(req);
      return Promise.resolve({ status, headers: {}, body: Buffer.from(body) });
    },
  };
}

/** An adapter port that answers each call with the next of `answers`, then fails the test on a further call. */
function sequence(...answers: { readonly status: number; readonly body: string }[]): AdapterHttp & { readonly sent: HttpRequest[] } {
  const sent: HttpRequest[] = [];
  return {
    sent,
    request(req: HttpRequest): Promise<HttpResponse> {
      sent.push(req);
      const next = answers[sent.length - 1];
      if (next === undefined) return Promise.reject(new RangeError('more calls than answers'));
      return Promise.resolve({ status: next.status, headers: {}, body: Buffer.from(next.body) });
    },
  };
}

const failing = (error: unknown): AdapterHttp => ({ request: () => Promise.reject(error) });
const listed = (over: Record<string, unknown> = {}): Record<string, unknown> => ({ id: ID, name: 'spare-one', status: 'active', partial_key_hint: 'sk-ant-api03-ab...WXYZ', expires_at: null, type: 'api_key', ...over });
const page = (data: unknown[], more: boolean, last?: string): { status: number; body: string } => ({ status: 200, body: JSON.stringify({ data, has_more: more, last_id: last ?? null }) });

// --- the port contract: the adapter over the HTTP fake, and the in-memory fake ------------------------------------------------------

spareControlContract('adapter over the HTTP fake', async (t) => {
  const api = await fakeKeysAdminApi(t);
  api.admins.add(MASTER);
  return {
    control: sparesOf(adapterHttpTo(api)),
    master,
    wrongMaster: lent(Buffer.from(OTHER), 'test:other'),
    add: (key) => void api.keys.set(key.id, { ...key }),
    platformStatus: (id) => api.keys.get(id)?.status,
    setReachable: (up) => {
      api.down = !up;
    },
    makeRefuse: (id) => api.script(id, { status: 400, body: '{}' }),
  };
});

spareControlContract('in-memory fake', () => {
  const fake = new FakeSpareControl({ bindsWith: BINDS, holdsInactive: HOLDS });
  fake.masters.add(MASTER);
  return {
    control: fake,
    master,
    wrongMaster: lent(Buffer.from(OTHER), 'test:other'),
    add: (key) => void fake.keys.set(key.id, { ...key }),
    platformStatus: (id) => fake.keys.get(id)?.status,
    setReachable: (up) => {
      fake.down = !up;
    },
    makeRefuse: (id) => fake.tell(id, 'refused'),
  };
});

test('KBOX-72 the in-memory fake gives each told outcome once, in order, changes nothing for it, then answers honestly', async () => {
  const fake = new FakeSpareControl({ bindsWith: BINDS, holdsInactive: HOLDS });
  fake.masters.add(MASTER);
  fake.keys.set(ID, { id: ID, name: 'n', hint: 'h', status: 'active', expiresAt: null });
  fake.tell(ID, 'refused', 'unreachable');
  assert.deepEqual([await fake.setStatus(ID, 'inactive', master), await fake.setStatus(ID, 'inactive', master)], ['refused', 'unreachable']);
  assert.equal(fake.keys.get(ID)?.status, 'active');
  assert.equal(await fake.setStatus(ID, 'inactive', master), 'done');
  assert.equal(fake.keys.get(ID)?.status, 'inactive');
  assert.deepEqual(fake.calls.map((c) => c.to), ['inactive', 'inactive', 'inactive']);
});

// --- the entry ---------------------------------------------------------------------------------------------------------------------

test('KBOX-72 KBOX-40 the Anthropic entry declares spares with the binding probes and the six holding probes, all still UNVERIFIED; Stripe declares none; the registry check passes', () => {
  const entry = createAnthropicEntry({ http: answering(200) });
  assert.deepEqual(entry.spares?.bindsWith, BINDS);
  assert.deepEqual(entry.spares?.holdsInactive, HOLDS);
  for (const id of HOLDS) assert.ok(entry.unverified.includes(id), `${id} is UNVERIFIED`);
  assert.equal(createStripeEntry({ http: answering(200) }).spares, undefined);
  assert.equal(checkRegistry([entry]).ok, true);
});

// --- setStatus: the HTTP status alone decides ---------------------------------------------------------------------------------------

/** Every outcome of the port with the HTTP statuses that give it; typed so that a new `SpareStatusOutcome` does not compile without a row. */
const STATUSES_OF: Readonly<Record<SpareStatusOutcome, readonly number[]>> = {
  done: [200],
  absent: [404],
  refused: [400, 409, 422],
  master_refused: [401, 403],
  unreachable: [429, 500, 502, 503, 418, 204, 302],
};
const OUTCOMES: readonly (readonly [number, SpareStatusOutcome])[] = Object.entries(STATUSES_OF).flatMap(([outcome, statuses]) =>
  statuses.map((status): readonly [number, SpareStatusOutcome] => [status, outcome as SpareStatusOutcome]),
);

test('KBOX-72 the outcomes of the port are exactly the outcomes the audit schema of spare.state_set accepts', () => {
  const field = AUDIT_SCHEMAS['spare.state_set'].outcome;
  assert.deepEqual(Object.keys(STATUSES_OF).sort(), [...field.values].sort());
});

test('KBOX-72 setStatus maps each HTTP status to its outcome whatever the body says: honest JSON, a lie, garbage, empty', async () => {
  const bodies = ['{}', '{"status":"active"}', '{"type":"error","error":{"type":"not_found_error"}}', 'not json', ''];
  for (const [status, outcome] of OUTCOMES) {
    for (const body of bodies) {
      assert.equal(await sparesOf(answering(status, body)).setStatus(ID, 'inactive', master), outcome, `${String(status)} ${body}`);
    }
  }
});

test('KBOX-72 setStatus sends one POST of the status to the key id with the master as x-api-key, and nothing else', async () => {
  const http = answering(200);
  await sparesOf(http).setStatus(ID, 'active', master);
  assert.equal(http.sent.length, 1);
  const [sent] = http.sent;
  assert.equal(sent?.method, 'POST');
  assert.equal(sent?.url, `https://api.anthropic.com/v1/organizations/api_keys/${ID}`);
  assert.equal(sent?.headers?.['x-api-key'], MASTER);
  assert.deepEqual(JSON.parse(Buffer.from(sent?.body ?? new Uint8Array()).toString('utf8')), { status: 'active' });
});

test('KBOX-72 setStatus never throws: every transport failure and an unexpected throw is unreachable, a master that cannot be a header is master_refused with no request', async () => {
  for (const code of ['refused', 'unreachable', 'timeout', 'too_large', 'malformed', 'invalid_request'] as const) {
    assert.equal(await sparesOf(failing(new HttpTransportError(code))).setStatus(ID, 'inactive', master), 'unreachable', code);
  }
  assert.equal(await sparesOf(failing(new TypeError('boom'))).setStatus(ID, 'inactive', master), 'unreachable', 'a throw of another kind');
  for (const bad of ['has space', 'new\nline', 'tab\t', 'nonascii-é', '']) {
    const http = answering(200);
    assert.equal(await sparesOf(http).setStatus(ID, 'inactive', lent(Buffer.from(bad), 'test:bad')), 'master_refused', JSON.stringify(bad));
    assert.equal(http.sent.length, 0, 'no call was made');
  }
});

test('KBOX-72 KBOX-71 a master whose use throws a plain Error (an unreadable vault) makes listAll and setStatus reject with that same error, with no request: no platform answer is invented', async () => {
  const boom = new Error('master file unreadable');
  const broken: Lent = { use: () => Promise.reject(boom) };
  const http = answering(200);
  await assert.rejects(sparesOf(http).listAll(broken), (e: unknown) => e === boom);
  await assert.rejects(sparesOf(http).setStatus(ID, 'inactive', broken), (e: unknown) => e === boom);
  assert.equal(http.sent.length, 0);
});

test('KBOX-72 setStatus: an id that cannot be a path segment is refused with no request, and one with a slash stays one encoded segment', async () => {
  for (const bad of ['', '.', '..']) {
    const http = answering(200);
    assert.equal(await sparesOf(http).setStatus(bad, 'inactive', master), 'refused', JSON.stringify(bad));
    assert.equal(http.sent.length, 0);
  }
  const http = answering(200);
  await sparesOf(http).setStatus('a/b?c', 'inactive', master);
  assert.equal(http.sent[0]?.url, 'https://api.anthropic.com/v1/organizations/api_keys/a%2Fb%3Fc');
});

// --- listAll: any failure is an incomplete listing, never a throw ---------------------------------------------------------------------


test('KBOX-72 listAll reads every status (no filter), the typed fields of each key, and the four statuses', async () => {
  const http = sequence(
    page([
      listed(),
      listed({ id: 'apikey_b', status: 'inactive', expires_at: '2027-06-01T12:00:00Z' }),
      listed({ id: 'apikey_c', status: 'archived', expires_at: '2027-06-01T14:00:00+02:00' }),
      listed({ id: 'apikey_d', status: 'expired', expires_at: '2027-06-01T12:00:00.123456Z', name: 'x' }),
    ], false),
  );
  const result = await sparesOf(http).listAll(master);
  assert.equal(result.complete, true);
  assert.deepEqual(result.keys.map((k) => [k.id, k.status, k.expiresAt]), [
    [ID, 'active', null],
    ['apikey_b', 'inactive', Date.UTC(2027, 5, 1, 12)],
    ['apikey_c', 'archived', Date.UTC(2027, 5, 1, 12)],
    ['apikey_d', 'expired', Date.UTC(2027, 5, 1, 12, 0, 0, 123)],
  ]);
  assert.equal(result.keys[0]?.hint, 'sk-ant-api03-ab...WXYZ');
  const url = new URL(http.sent[0]?.url ?? '');
  assert.equal(url.pathname, '/v1/organizations/api_keys');
  assert.equal(url.searchParams.has('status'), false);
  assert.equal(http.sent[0]?.method, 'GET');
});

test('KBOX-72 listAll follows the pages, and a page that cannot be read after the first leaves the keys read so far, incomplete', async () => {
  const whole = sequence(page([listed()], true, ID), page([listed({ id: 'apikey_b' })], false));
  assert.deepEqual((await sparesOf(whole).listAll(master)).keys.map((k) => k.id), [ID, 'apikey_b']);
  assert.equal(new URL(whole.sent[1]?.url ?? '').searchParams.get('after_id'), ID);
  const cut = await sparesOf(sequence(page([listed()], true, ID), { status: 500, body: '{}' })).listAll(master);
  assert.equal(cut.complete, false);
  assert.deepEqual(cut.keys.map((k) => k.id), [ID]);
});

test('KBOX-72 listAll: a first page that answers 200 and a later page that answers 401 is incomplete', async () => {
  const cut = await sparesOf(sequence(page([listed()], true, ID), { status: 401, body: '{}' })).listAll(master);
  assert.equal(cut.complete, false);
});

test('KBOX-72 listAll: a lowercase t and z in an RFC 3339 expiry give the same epoch milliseconds as the uppercase form', async () => {
  const result = await sparesOf(sequence(page([listed({ expires_at: '2027-06-01t12:00:00.5z' }), listed({ id: 'apikey_b', expires_at: '2027-06-01T12:00:00.5Z' })], false))).listAll(master);
  assert.equal(result.complete, true);
  assert.deepEqual(result.keys.map((k) => k.expiresAt), [Date.UTC(2027, 5, 1, 12, 0, 0, 500), Date.UTC(2027, 5, 1, 12, 0, 0, 500)]);
});

test('KBOX-72 listAll: every failure of the first page is an incomplete empty listing, never a throw', async () => {
  const bad: readonly (readonly [string, AdapterHttp])[] = [
    ['401', answering(401)],
    ['403', answering(403)],
    ['429', answering(429)],
    ['500', answering(500)],
    ['unparsable body', answering(200, 'not json')],
    ['no data array', answering(200, '{"data":"x"}')],
    ['a key with no id', sequence(page([{ status: 'active', expires_at: null }], false))],
    ['a status outside the four', sequence(page([listed({ status: 'frozen' })], false))],
    ['an expiry that is not RFC 3339', sequence(page([listed({ expires_at: 'next week' })], false))],
    ['an expiry that is a number', sequence(page([listed({ expires_at: 1790000000 })], false))],
    ['no expiry field at all', sequence(page([{ id: ID, name: 'n', status: 'active', partial_key_hint: 'a...b' }], false))],
    ['transport refused', failing(new HttpTransportError('refused'))],
    ['transport timeout', failing(new HttpTransportError('timeout'))],
    ['another throw', failing(new TypeError('boom'))],
  ];
  for (const [what, http] of bad) assert.deepEqual(await sparesOf(http).listAll(master), { complete: false, keys: [] }, what);
  const header = answering(200);
  assert.deepEqual(await sparesOf(header).listAll(lent(Buffer.from('has space'), 'test:bad')), { complete: false, keys: [] });
  assert.equal(header.sent.length, 0);
});

test('KBOX-72 listAll: an empty organization is a complete empty listing', async () => {
  assert.deepEqual(await sparesOf(sequence(page([], false))).listAll(master), { complete: true, keys: [] });
});

test('KBOX-72 setStatus puts the asked status, active or inactive, in the body of the update', async () => {
  const http = answering(200);
  const spares = sparesOf(http);
  await spares.setStatus(ID, 'active', master);
  await spares.setStatus(ID, 'inactive', master);
  const statuses = http.sent.map((r) => (JSON.parse(Buffer.from(r.body ?? new Uint8Array()).toString('utf8')) as { status: string }).status);
  assert.deepEqual(statuses, ['active', 'inactive']);
});
