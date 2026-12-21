// KBOX-69 (revision 6, unit spare-paste): adding spares is one paste task with several values. `POST /api/spares` opens it for one admin key of
// a paste-source platform; each signed submit to `/p/<id>` carries up to SPARES_PER_SUBMIT values, each checked in order (floor and shape, kind,
// duplicate, pool full, verifier, binding, store) and held or refused alone. Real core, real approver proofs, the real Anthropic and Stripe
// entries with the verifier replaced by one whose answers each test names, the in-memory spare control, the real file vault. Values are
// synthetic (`kbox-test` filler).
import assert from 'node:assert/strict';
import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { createAnthropicEntry } from '../src/platforms/anthropic/index.ts';
import { createStripeEntry } from '../src/platforms/stripe/index.ts';
import type { PlatformEntry } from '../src/ports/platform.ts';
import type { KeyClass, Lent } from '../src/ports/types.ts';
import * as actions from '../src/pure/actions.ts';
import { POOL_MAX, SPARES_PER_SUBMIT, spareRef } from '../src/pure/spares.ts';
import { createDeletionStore } from '../src/shell/deletion-store.ts';
import type { PlatformSource } from '../src/shell/rotation-ports.ts';
import { adapterHttpTo, canary, waitUntil } from './kit/index.ts';
import { fakeAnthropic } from './fakes/anthropic-api.ts';
import type { Teardown } from './fakes/loopback.ts';
import { sourceOf } from './fakes/platform-entry.ts';
import { CountingSpareControl, HeldVerifier } from './fakes/spare-paste-platform.ts';
import { fakeStripe } from './fakes/stripe-api.ts';
import { deleteWorld } from './support/delete-world.ts';
import { routesWorld } from './support/routes-world.ts';
import type { PasteView, RoutesWorld } from './support/routes-world.ts';

// --- fixtures ----------------------------------------------------------------------------------------------------------------------

const DAY = 24 * 3600_000;
const ANTHROPIC = 'anthropic';
const STRIPE = 'stripe';
/** A paste-only entry with no verifier: no pool can ever be checked there (`no_verifier`). */
const QUIET = 'quiet';
/** An app key value; its 4-character tag ends it, so the platform's hint for it is the start and the tag. */
const app = (tag: string, fill = 'x'): string => `sk-ant-api03-kbox-test-${fill.repeat(40)}${tag}`;
const hintOf = (tag: string): string => `sk-ant-api03...${tag}`;
const admin = (tag: string): string => `sk-ant-admin01-kbox-test-${'y'.repeat(40)}${tag}`;
const restricted = (tag: string): string => `rk_live_kbox${'T'.repeat(30)}${tag}`;
const REQUESTER = { kind: 'token', label: 'mission-control' } as const;

interface SpareWorld {
  readonly w: RoutesWorld;
  readonly control: CountingSpareControl;
  readonly verifier: HeldVerifier;
  /**
   * Which master the KBOX-57 choice gives: the one master, none, or one whose read fails inside `Lent.use`. `unreadableFrom` makes the
   * master unreadable from that read on (1 is the first), so an earlier value of a submit passes and a later one throws.
   */
  readonly master: { mode: 'one' | 'none' | 'unreadable'; unreadableFrom?: number; reads: number };
}

/** A master whose read fails: the box's own store failing inside `Lent.use`, which no spare control answer stands for (KBOX-72). */
const unreadable: Lent = { use: () => Promise.reject(new Error('the master store failed')) };

/** `bound: true` proves the entry's `spares.bindsWith` probes (they leave its unverified list); by default they are UNVERIFIED, as today. */
async function world(t: Teardown & Parameters<typeof routesWorld>[0], o: { readonly bound?: boolean } = {}): Promise<SpareWorld> {
  const realAnthropic = createAnthropicEntry({ http: adapterHttpTo(await fakeAnthropic(t)) });
  const probes = realAnthropic.spares;
  assert.ok(probes !== undefined, 'the Anthropic entry declares spare control');
  const control = new CountingSpareControl({ bindsWith: probes.bindsWith, holdsInactive: probes.holdsInactive });
  const verifier = new HeldVerifier();
  const unverified = o.bound === true ? realAnthropic.unverified.filter((p) => !probes.bindsWith.includes(p)) : realAnthropic.unverified;
  const entries: PlatformEntry[] = [
    { ...realAnthropic, verifier: verifier.verifier, spares: control, unverified },
    { ...createStripeEntry({ http: adapterHttpTo(await fakeStripe(t)) }), verifier: verifier.verifier },
    { id: QUIET, shape: { prefix: 'qt-', alphabet: 'hex', coreLength: { min: 32, max: 32 }, random: true }, classify: () => 'admin', unverified: [] },
  ];
  const master: SpareWorld['master'] = { mode: 'one', reads: 0 };
  const w = await routesWorld(t, {
    source: (real: PlatformSource): PlatformSource => {
      const own = sourceOf(entries);
      return {
        ...real,
        platform: (id) => own.platform(id) ?? real.platform(id),
        master: (platform, at, items) => {
          master.reads += 1;
          if (master.mode === 'none') return { ok: false, code: 'no_master' };
          if (master.mode === 'unreadable' || (master.unreadableFrom !== undefined && master.reads >= master.unreadableFrom)) return { ok: true, value: unreadable };
          return real.master(platform, at, items);
        },
      };
    },
  });
  control.masters.add(Buffer.from(w.platform.masterBytes).toString('utf8'));
  return { w, control, verifier, master };
}

/** A key the box holds, put straight into the stores: one file and one row per generation. Grace is one hour. */
function seedKey(w: RoutesWorld, o: { readonly name: string; readonly platform?: string; readonly class: KeyClass; readonly gens?: readonly { readonly gen: number; readonly status: 'current' | 'grace'; readonly value: string }[] }): string {
  const platform = o.platform ?? ANTHROPIC;
  const keyref = `${platform}/shop/${o.name}`;
  const gens = o.gens ?? [{ gen: 1, status: 'current', value: app(`C${o.name.slice(0, 3)}`, 'c') }];
  w.parts.meta.putKey({
    keyref,
    platform,
    name: o.name,
    projects: ['shop'],
    class: o.class,
    status: 'works',
    gen_current: gens.find((g) => g.status === 'current')?.gen ?? 1,
    schedule: { rotate_every_days: 90, grace_hours: 1, next_due_at: null, expires_at: null },
    coverage: null,
    last_use_at: null,
  });
  w.rotation.store.putKeyInfo(keyref, { scopeItems: o.class === 'master' ? ['admin'] : ['read'], location: {}, rotatedAt: w.clock.now(), markAdmin: o.class === 'admin' });
  for (const g of gens) {
    w.parts.vault.put(keyref, g.gen, Buffer.from(g.value));
    w.rotation.store.putGen({ keyref, gen: g.gen, status: g.status, platformKeyId: null, location: {} });
  }
  return keyref;
}

const openSpares = (w: RoutesWorld, keyref: string) => w.api('/api/spares', { json: { keyref } });
async function openTask(w: RoutesWorld, keyref: string): Promise<string> {
  const reply = await openSpares(w, keyref);
  assert.equal(reply.status, 202, reply.body);
  const id = (reply.json() as { paste_task_id: string }).paste_task_id;
  assert.equal(typeof id, 'string');
  return id;
}

type SpareView = PasteView & { readonly title: string; readonly lines: readonly string[]; readonly platform_link?: string; readonly values_max?: number };
async function render(w: RoutesWorld, id: string, cookie?: string): Promise<{ view: SpareView; cookie: string; body: string }> {
  const c = cookie ?? (await w.view());
  const reply = await w.call(`/p/${id}`, { cookie: c });
  assert.equal(reply.status, 200, reply.body);
  return { view: reply.json() as SpareView, cookie: c, body: reply.body };
}

/** One submit through the real route with a fresh page and proof. */
async function send(w: RoutesWorld, id: string, body: { readonly values: readonly string[] } | { readonly finished: true }) {
  const { view, cookie } = await render(w, id);
  return w.call(`/p/${id}`, { json: { ...body, proof: w.pasteProof(view) }, cookie });
}

interface Result {
  readonly index: number;
  readonly outcome: 'held' | 'refused';
  readonly code?: string;
}
const resultsOf = (reply: { json(): unknown }): readonly Result[] => (reply.json() as { results: readonly Result[] }).results;
const held = (index: number, code?: string): Result => ({ index, outcome: 'held', ...(code === undefined ? {} : { code }) });
const refused = (index: number, code: string): Result => ({ index, outcome: 'refused', code });

const rowsOf = (w: RoutesWorld, keyref: string) => w.rotation.spares.list(keyref);
const filesOf = (w: RoutesWorld, keyref: string): readonly number[] => w.parts.vault.generations(spareRef(keyref));
const stillPending = async (w: RoutesWorld, id: string): Promise<boolean> => (await w.call(`/p/${id}`, { cookie: await w.view() })).status === 200;
const decidedEvents = (w: RoutesWorld, id: string) => w.parts.events.after(0).filter((e) => e.kind === 'approval.decided' && e.data['approval_id'] === id);
/** Fills the key's pool straight through the store, `n` spares, none of whose values any test pastes. */
function fill(w: RoutesWorld, keyref: string, n: number): void {
  for (let i = 0; i < n; i += 1) w.rotation.spares.insert({ keyref, value: Buffer.from(app(`F${String(i).padStart(3, '0')}`, 'f')), pasteId: 'apr_seededseededseed' });
}

// --- POST /api/spares --------------------------------------------------------------------------------------------------------------

test('KBOX-69 KBOX-34 POST /api/spares for an admin key of a paste-source platform answers 202 with a paste task in the add_spares slot, and no approval row', async (t) => {
  const { w } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  const opened = w.parts.events.after(0).filter((e) => e.kind === 'approval.opened');
  assert.deepEqual(opened.map((e) => [e.data['approval_id'], e.data['approval_kind'], e.data['slot']]), [[id, 'add_spares', `add_spares:${keyref}`]]);
  assert.equal(w.parts.meta.snapshot().approvals.length, 0, 'a paste task is never an approval row (KBOX-60 F3)');
  assert.equal(await stillPending(w, id), true);
});

test('KBOX-69 POST /api/spares refuses an unknown key not_found, a key on an issuer platform no_pool, a master and an ordinary key pool_class, and a key no verifier applies to no_verifier', async (t) => {
  const { w } = await world(t);
  const unknown = await openSpares(w, `${ANTHROPIC}/shop/NOPE`);
  assert.equal(unknown.status, 404, unknown.body);
  const cases: readonly [keyref: string, code: string][] = [
    [seedKey(w, { name: 'ISSUED', platform: 'fake', class: 'admin', gens: [{ gen: 1, status: 'current', value: 'fk-issued-value-0000000000000000' }] }), 'no_pool'],
    [seedKey(w, { name: 'MASTER', class: 'master', gens: [{ gen: 1, status: 'current', value: admin('MAS1') }] }), 'pool_class'],
    [seedKey(w, { name: 'ORDINARY', class: 'ordinary' }), 'pool_class'],
    [seedKey(w, { name: 'SILENT', platform: QUIET, class: 'admin', gens: [{ gen: 1, status: 'current', value: `qt-${'a'.repeat(32)}` }] }), 'no_verifier'],
  ];
  for (const [keyref, code] of cases) {
    const reply = await openSpares(w, keyref);
    assert.equal(reply.status, 422, `${keyref}: ${reply.body}`);
    assert.match(reply.body, new RegExp(`"${code}"`), keyref);
  }
  assert.equal(w.parts.events.after(0).filter((e) => e.kind === 'approval.opened').length, 0, 'no task opened');
});

test('KBOX-69 POST /api/spares refuses key_deleting for an open deletion and for a pending delete_key, before pool_full', async (t) => {
  const { w } = await world(t);
  const deleting = seedKey(w, { name: 'DYING', class: 'admin' });
  fill(w, deleting, POOL_MAX);
  createDeletionStore(w.parts.db, w.clock, w.parts.hub).open({ approvalId: 'apr_del', keyref: deleting, platform: ANTHROPIC, runId: 'run_del', gen: 1, intentName: 'intent-del' });
  const waiting = seedKey(w, { name: 'ASKED', class: 'admin' });
  w.propose({ kind: 'delete_key', keyref: waiting });
  for (const keyref of [deleting, waiting]) {
    const reply = await openSpares(w, keyref);
    assert.equal(reply.status, 422, reply.body);
    assert.match(reply.body, /"key_deleting"/);
  }
});

test('KBOX-69 POST /api/spares refuses pool_full at POOL_MAX live spares, and opens one below it', async (t) => {
  const { w } = await world(t);
  const full = seedKey(w, { name: 'FULL', class: 'admin' });
  fill(w, full, POOL_MAX);
  const reply = await openSpares(w, full);
  assert.equal(reply.status, 422, reply.body);
  assert.match(reply.body, /"pool_full"/);
  const almost = seedKey(w, { name: 'ALMOST', class: 'admin' });
  fill(w, almost, POOL_MAX - 1);
  await openTask(w, almost);
});

test('KBOX-7 a second token asking for spares of the same key is refused naming the pending task; the same token gets the same task back', async (t) => {
  const { w } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  const other = w.token('another-agent', 'control');
  const taken = await w.call('/api/spares', { token: other, json: { keyref } });
  assert.equal(taken.status, 409, taken.body);
  assert.match(taken.body, new RegExp(id));
  assert.equal(await openTask(w, keyref), id);
});

test('KBOX-53 KBOX-69 add_spares is the 17th kind and paste-only: POST /api/proposals refuses it as it refuses a kind outside PROPOSAL_ROUTE_KINDS', async (t) => {
  const { w } = await world(t);
  assert.equal(actions.ACTION_KINDS.length, 17);
  assert.deepEqual(actions.PASTE_ONLY_KINDS, ['add_spares']);
  assert.deepEqual(
    actions.PROPOSAL_ROUTE_KINDS.filter((k) => (actions.PASTE_ONLY_KINDS as readonly string[] | undefined)?.includes(k) ?? true),
    [],
    'PROPOSAL_ROUTE_KINDS holds no paste-only kind',
  );
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const outside = await w.api('/api/proposals', { json: { action: { kind: 'install_update', install: 'a'.repeat(64), commit: 'b'.repeat(40), base: 'c'.repeat(64) } } });
  const spares = await w.api('/api/proposals', { json: { action: { kind: 'add_spares', keyref } } });
  assert.equal(spares.status, outside.status, spares.body);
  assert.equal(spares.status, 400);
  assert.equal(w.parts.meta.snapshot().approvals.length, 0);
});

// --- the page -----------------------------------------------------------------------------------------------------------------------

test('KBOX-69 KBOX-8 the page shows the title, the spare words, the fixed rule, the adapter link and up to SPARES_PER_SUBMIT fields, and offers no verify hint', async (t) => {
  const { w } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const { view } = await render(w, await openTask(w, keyref));
  assert.equal(view.title, `Spare keys for ${keyref}`);
  assert.ok(view.lines.some((l) => l.startsWith('Make each spare at anthropic ')), view.lines.join('\n'));
  assert.ok(view.lines.some((l) => l.startsWith('In the Console give each spare no expiry')));
  assert.equal(view.lines.at(-1), 'Only paste where you see your phrase.');
  assert.equal(view.lines.includes('Create the key on your phone, at the platform, then paste it here.'), false, 'not the one-key ask');
  assert.equal(typeof view.platform_link, 'string');
  assert.equal(view.values_max, SPARES_PER_SUBMIT);
  assert.equal(view.verify_hints, undefined);
});

// --- the KBOX-12 refusal table on the new body ----------------------------------------------------------------------------------------

test('KBOX-12 KBOX-69 a spare submit without the device signature, for another paste id, with a reused nonce or without a view session is refused and stores nothing', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  const value = app('AAA1');
  verifier.accepted.add(value);
  const post = (cookie: string | undefined, proof: unknown) => w.call(`/p/${id}`, { json: { values: [value], proof }, ...(cookie === undefined ? {} : { cookie }) });

  const one = await render(w, id);
  assert.equal((await post(one.cookie, { ...w.pasteProof(one.view), device_signature: Buffer.alloc(64).toString('base64url') })).status, 403, 'no device signature');
  const two = await render(w, id);
  assert.equal((await post(two.cookie, w.pasteProof(two.view, 'apr_AAAAAAAAAAAAAAAA'))).status, 403, 'another paste id');
  const three = await render(w, id);
  assert.equal((await post(undefined, w.pasteProof(three.view))).status, 401, 'no view session');
  const four = await render(w, id);
  const proof = w.pasteProof(four.view);
  assert.equal((await w.call(`/p/${id}`, { json: { values: ['sk-ant-short'], proof }, cookie: four.cookie })).status, 422, 'a refused value still spends the nonce');
  assert.equal((await post(four.cookie, proof)).status, 403, 'a reused nonce');
  assert.deepEqual(rowsOf(w, keyref), []);
  assert.deepEqual(filesOf(w, keyref), []);
  assert.deepEqual(verifier.seen, [], 'the verifier never saw the value');
  assert.equal(await stillPending(w, id), true);
});

test('KBOX-12 KBOX-69 a body that does not fit the task is bad_request: one value on a spare task, values on a rotation task, too many or no values, finished with values, a verify hint', async (t) => {
  const { w } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  const rotation = w.rotation.paste.open({ action: { kind: 'rotate_key', keyref: seedKey(w, { name: 'ROT', class: 'admin' }) }, requester: REQUESTER }).paste_id;
  const post = async (task: string, body: Record<string, unknown>) => {
    const { view, cookie } = await render(w, task);
    return w.call(`/p/${task}`, { json: { ...body, proof: w.pasteProof(view) }, cookie });
  };
  const bodies: readonly [task: string, body: Record<string, unknown>][] = [
    [id, { value: app('AAA1') }],
    [rotation, { values: [app('AAA1')] }],
    [id, { values: Array.from({ length: SPARES_PER_SUBMIT + 1 }, (_, i) => app(`M${String(i).padStart(3, '0')}`)) }],
    [id, { values: [] }],
    [id, { values: [app('AAA1')], finished: true }],
    [id, { finished: false }],
    [id, { values: [7] }],
    [id, { values: [app('AAA1')], verify_hint: 'models' }],
  ];
  for (const [task, body] of bodies) assert.equal((await post(task, body)).status, 400, JSON.stringify(body));
  assert.deepEqual(rowsOf(w, keyref), []);
  assert.equal(await stillPending(w, id), true);
  assert.equal(await stillPending(w, rotation), true);
});

// --- whole-submit refusals ----------------------------------------------------------------------------------------------------------

test('KBOX-69 a submit for a key with an open deletion is refused key_deleting: the task is failed and nothing is stored', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  createDeletionStore(w.parts.db, w.clock, w.parts.hub).open({ approvalId: 'apr_del', keyref, platform: ANTHROPIC, runId: 'run_del', gen: 1, intentName: 'intent-del' });
  const reply = await send(w, id, { values: [app('AAA1')] });
  assert.equal(reply.status, 422, reply.body);
  assert.match(reply.body, /"key_deleting"/);
  assert.deepEqual(rowsOf(w, keyref), []);
  assert.deepEqual(filesOf(w, keyref), []);
  assert.deepEqual(verifier.seen, []);
  assert.equal(await stillPending(w, id), false, 'the task is settled failed');
});

test('KBOX-69 a submit for a key with a pending delete_key is refused key_deleting and stores nothing', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  w.propose({ kind: 'delete_key', keyref });
  const reply = await send(w, id, { values: [app('AAA1')] });
  assert.equal(reply.status, 422, reply.body);
  assert.match(reply.body, /"key_deleting"/);
  assert.deepEqual(rowsOf(w, keyref), []);
  assert.equal(await stillPending(w, id), false);
});

test('KBOX-62 KBOX-69 a deletion\'s expiry of the tasks naming its key expires a pending add_spares task', async (t) => {
  const { w } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  w.rotation.paste.expireNaming(keyref);
  assert.equal(await stillPending(w, id), false);
  assert.deepEqual(decidedEvents(w, id).map((e) => e.data['decision']), ['expired']);
});

test('KBOX-69 a deletion opened while a submit\'s verifier call is in flight leaves no row and no file: the value is refused key_deleting', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  verifier.hold();
  const pending = send(w, id, { values: [app('AAA1')] });
  await waitUntil(() => verifier.seen.length === 1, 'the submit to reach the verifier');
  createDeletionStore(w.parts.db, w.clock, w.parts.hub).open({ approvalId: 'apr_del', keyref, platform: ANTHROPIC, runId: 'run_del', gen: 1, intentName: 'intent-del' });
  verifier.release();
  const reply = await pending;
  assert.equal(reply.status, 422, reply.body);
  assert.deepEqual(resultsOf(reply), [refused(0, 'key_deleting')]);
  assert.deepEqual(rowsOf(w, keyref), []);
  assert.deepEqual(filesOf(w, keyref), []);
});

// --- the per-value checks -----------------------------------------------------------------------------------------------------------

test('KBOX-69 each value is checked alone, in order: too_short, bad_shape, wrong_kind, duplicate, verifier_rejected and verifier_unreachable refuse only their value, and the others are held', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  const [a, b] = [app('AAA1'), app('BBB2')];
  verifier.accepted.add(a).add(b).add(admin('ADM1'));
  verifier.unreachable.add(app('UUU4'));
  const values = [a, 'sk-ant-short', 'xx-this-is-not-a-key-at-all-000', admin('ADM1'), a, app('RRR3'), app('UUU4'), b];
  const reply = await send(w, id, { values });
  assert.equal(reply.status, 200, reply.body);
  assert.deepEqual(resultsOf(reply), [
    held(0, 'unbound'),
    refused(1, 'too_short'),
    refused(2, 'bad_shape'),
    refused(3, 'wrong_kind'),
    refused(4, 'duplicate'),
    refused(5, 'verifier_rejected'),
    refused(6, 'verifier_unreachable'),
    held(7, 'unbound'),
  ]);
  assert.deepEqual(verifier.seen, [a, app('RRR3'), app('UUU4'), b], 'a value refused before the verifier never reaches it');
  assert.deepEqual(rowsOf(w, keyref).map((s) => [s.seq, s.status, s.platformState, s.platformKeyId, s.expiresAt, s.pasteId]), [
    [1, 'held', 'active', null, null, id],
    [2, 'held', 'active', null, null, id],
  ]);
  assert.deepEqual(filesOf(w, keyref), [1, 2], 'the row is inserted, then the file written');
  assert.equal((reply.json() as { held_total: number }).held_total, 2);
});

test('KBOX-69 KBOX-12 a value equal to the key\'s current generation, to a held spare, or to another key\'s grace generation is refused duplicate', async (t) => {
  const { w, verifier } = await world(t);
  const current = app('CUR1', 'c');
  const grace = app('GRA1', 'g');
  const keyref = seedKey(w, { name: 'APP', class: 'admin', gens: [{ gen: 1, status: 'current', value: current }] });
  seedKey(w, { name: 'OTHER', class: 'admin', gens: [{ gen: 1, status: 'grace', value: grace }, { gen: 2, status: 'current', value: app('OTH2', 'o') }] });
  const spare = app('SPA1', 's');
  w.rotation.spares.insert({ keyref, value: Buffer.from(spare), pasteId: 'apr_seededseededseed' });
  for (const v of [current, grace, spare]) verifier.accepted.add(v);
  const reply = await send(w, await openTask(w, keyref), { values: [current, spare, grace] });
  assert.equal(reply.status, 422, reply.body);
  assert.deepEqual(resultsOf(reply), [refused(0, 'duplicate'), refused(1, 'duplicate'), refused(2, 'duplicate')]);
  assert.deepEqual(verifier.seen, []);
  assert.equal(rowsOf(w, keyref).length, 1);
});

test('KBOX-12 (revision 8) a rotation paste of a value the box holds as a spare of another key is refused duplicate: the walk covers spare files', async (t) => {
  const { w, verifier } = await world(t);
  const spare = app('SPA1', 's');
  const owner = seedKey(w, { name: 'APP', class: 'admin' });
  w.rotation.spares.insert({ keyref: owner, value: Buffer.from(spare), pasteId: 'apr_seededseededseed' });
  const rotated = seedKey(w, { name: 'ROT', class: 'admin' });
  verifier.accepted.add(spare);
  const id = w.rotation.paste.open({ action: { kind: 'rotate_key', keyref: rotated }, requester: REQUESTER }).paste_id;
  const { view, cookie } = await render(w, id);
  const reply = await w.call(`/p/${id}`, { json: { value: spare, proof: w.pasteProof(view) }, cookie });
  assert.equal(reply.status, 422, reply.body);
  assert.match(reply.body, /"duplicate"/);
  assert.deepEqual(verifier.seen, []);
});

test('KBOX-69 a spare file the vault cannot read refuses the value cannot_compare (fail closed), and nothing is stored', async (t) => {
  const { w, verifier } = await world(t);
  const other = seedKey(w, { name: 'OTHER', class: 'admin' });
  w.rotation.spares.insert({ keyref: other, value: Buffer.from(app('SPA1', 's')), pasteId: 'apr_seededseededseed' });
  // The world's temp dir removal unlinks the file whatever its mode (it needs only the directory's), so no restore is registered.
  chmodSync(join(w.stateDir, 'vault', ...spareRef(other).split('/'), '1'), 0o000);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  verifier.accepted.add(app('AAA1'));
  const reply = await send(w, await openTask(w, keyref), { values: [app('AAA1')] });
  assert.equal(reply.status, 422, reply.body);
  assert.deepEqual(resultsOf(reply), [refused(0, 'cannot_compare')]);
  assert.deepEqual(rowsOf(w, keyref), []);
});

test('KBOX-69 the same value twice in one submit holds the first and refuses the second duplicate', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  verifier.accepted.add(app('AAA1'));
  const reply = await send(w, await openTask(w, keyref), { values: [app('AAA1'), app('AAA1')] });
  assert.deepEqual(resultsOf(reply), [held(0, 'unbound'), refused(1, 'duplicate')]);
  assert.equal(rowsOf(w, keyref).length, 1);
});

test('KBOX-69 an earlier value of the same submit counts as held even when it was refused: the same value twice, the first verifier_unreachable, comes back duplicate for the second and never reaches the verifier again', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  verifier.unreachable.add(app('AAA1'));
  const reply = await send(w, await openTask(w, keyref), { values: [app('AAA1'), app('AAA1')] });
  assert.equal(reply.status, 422, reply.body);
  assert.deepEqual(resultsOf(reply), [refused(0, 'verifier_unreachable'), refused(1, 'duplicate')]);
  assert.deepEqual(verifier.seen, [app('AAA1')], 'the second copy is refused before the verifier');
  assert.deepEqual(rowsOf(w, keyref), []);
});

test('KBOX-69 two submits of the same value whose verifier calls overlap hold it once', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  verifier.hold();
  const first = send(w, id, { values: [app('AAA1')] });
  await waitUntil(() => verifier.seen.length === 1, 'the first submit to reach the verifier');
  const second = send(w, id, { values: [app('AAA1')] });
  await waitUntil(() => verifier.seen.length === 2, 'the second submit to reach the verifier');
  verifier.release();
  const outcomes = (await Promise.all([first, second])).flatMap((r) => resultsOf(r).map((x) => x.code ?? x.outcome)).sort();
  assert.deepEqual(outcomes, ['duplicate', 'unbound']);
  assert.equal(rowsOf(w, keyref).length, 1);
  assert.deepEqual(filesOf(w, keyref), [1]);
});

test('KBOX-69 an 11th value is refused pool_full and the 10th held value settles the task with exactly one approval.decided', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  fill(w, keyref, POOL_MAX - 1);
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1')).add(app('BBB2'));
  const reply = await send(w, id, { values: [app('AAA1'), app('BBB2')] });
  assert.equal(reply.status, 200, reply.body);
  assert.deepEqual(resultsOf(reply), [held(0, 'unbound'), refused(1, 'pool_full')]);
  assert.deepEqual(verifier.seen, [app('AAA1')], 'pool_full comes before the verifier');
  assert.equal(await stillPending(w, id), false, 'the pool reached POOL_MAX: the task is done');
  assert.deepEqual(decidedEvents(w, id).map((e) => e.data['decision']), ['approved']);
  const executed = w.parts.events.after(0).filter((e) => e.kind === 'approval.executed' && e.data['approval_id'] === id);
  assert.deepEqual(executed.map((e) => [e.data['result'], e.data['reason_code']]), [['done', 'ok']]);
});

test('KBOX-69 two overlapping submits that would together pass POOL_MAX hold one value and refuse the other pool_full', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  fill(w, keyref, POOL_MAX - 1);
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1')).add(app('BBB2'));
  verifier.hold();
  const first = send(w, id, { values: [app('AAA1')] });
  await waitUntil(() => verifier.seen.length === 1, 'the first submit to reach the verifier');
  const second = send(w, id, { values: [app('BBB2')] });
  await waitUntil(() => verifier.seen.length === 2, 'the second submit to reach the verifier');
  verifier.release();
  const outcomes = (await Promise.all([first, second])).flatMap((r) => resultsOf(r).map((x) => x.code ?? x.outcome)).sort();
  assert.deepEqual(outcomes, ['pool_full', 'unbound']);
  assert.equal(rowsOf(w, keyref).filter((s) => s.status === 'held').length, POOL_MAX);
});

test('KBOX-69 a vault write that fails deletes the row and refuses the value store_failed', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  // A directory where spare 1's file goes: the write's final rename cannot replace it, and the vault's listing skips it (not a file).
  const blocker = join(w.stateDir, 'vault', ...spareRef(keyref).split('/'), '1');
  mkdirSync(blocker, { recursive: true });
  writeFileSync(join(blocker, 'keep'), 'x');
  verifier.accepted.add(app('AAA1'));
  const reply = await send(w, await openTask(w, keyref), { values: [app('AAA1')] });
  assert.equal(reply.status, 422, reply.body);
  assert.deepEqual(resultsOf(reply), [refused(0, 'store_failed')]);
  assert.deepEqual(rowsOf(w, keyref), []);
});

test('KBOX-69 every value refused gives 422 rejected with the results, the task still pending, and no event', async (t) => {
  const { w } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  const events = w.parts.events.after(0).length;
  const reply = await send(w, id, { values: ['sk-ant-short', app('RRR1')] });
  assert.equal(reply.status, 422, reply.body);
  assert.equal((reply.json() as { error: { code: string } }).error.code, 'rejected');
  assert.deepEqual(resultsOf(reply), [refused(0, 'too_short'), refused(1, 'verifier_rejected')]);
  assert.equal(await stillPending(w, id), true);
  assert.equal(w.parts.events.after(0).length, events, 'a submit that leaves the task pending emits no event');
});

// --- binding ------------------------------------------------------------------------------------------------------------------------

test('KBOX-69 KBOX-72 with the bindsWith probes UNVERIFIED no listing is made and every spare is held unbound', async (t) => {
  const { w, control, verifier } = await world(t);
  control.keys.set('key_1', { id: 'key_1', name: 'spare one', hint: hintOf('AAA1'), status: 'active', expiresAt: null });
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  verifier.accepted.add(app('AAA1'));
  const reply = await send(w, await openTask(w, keyref), { values: [app('AAA1')] });
  assert.deepEqual(resultsOf(reply), [held(0, 'unbound')]);
  assert.equal(control.listings, 0);
  assert.equal(rowsOf(w, keyref)[0]?.platformKeyId, null);
});

test('KBOX-69 with the probes proven, one listed key whose hint fits binds the spare: its id and expiry are recorded', async (t) => {
  const { w, control, verifier } = await world(t, { bound: true });
  const expiry = w.clock.now() + 400 * DAY;
  control.keys.set('key_1', { id: 'key_1', name: 'spare one', hint: hintOf('AAA1'), status: 'active', expiresAt: expiry });
  control.keys.set('key_2', { id: 'key_2', name: 'spare two', hint: hintOf('BBB2'), status: 'active', expiresAt: null });
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  verifier.accepted.add(app('AAA1')).add(app('BBB2'));
  const reply = await send(w, await openTask(w, keyref), { values: [app('AAA1'), app('BBB2')] });
  assert.deepEqual(resultsOf(reply), [held(0), held(1)]);
  assert.deepEqual(rowsOf(w, keyref).map((s) => [s.platformKeyId, s.expiresAt, s.platformState]), [
    ['key_1', expiry, 'active'],
    ['key_2', null, 'active'],
  ]);
  assert.deepEqual(control.calls, [], 'the paste makes no status call');
});

test('KBOX-69 two listed keys whose hints fit, a listed hint that also fits the key\'s current value, an incomplete listing, no master, or an id that cannot be a path segment each hold the spare unbound', async (t) => {
  const cases: readonly [name: string, arrange: (s: SpareWorld) => void][] = [
    ['two matches', (s) => {
      s.control.keys.set('key_1', { id: 'key_1', name: 'one', hint: hintOf('AAA1'), status: 'active', expiresAt: null });
      s.control.keys.set('key_2', { id: 'key_2', name: 'two', hint: 'sk-ant...AAA1', status: 'inactive', expiresAt: null });
    }],
    ['reverse match', (s) => {
      s.control.keys.set('key_1', { id: 'key_1', name: 'one', hint: hintOf('AAA1'), status: 'active', expiresAt: null });
      seedKey(s.w, { name: 'NEAR', class: 'admin', gens: [{ gen: 1, status: 'current', value: app('AAA1', 'n') }] });
    }],
    ['incomplete listing', (s) => {
      s.control.keys.set('key_1', { id: 'key_1', name: 'one', hint: hintOf('AAA1'), status: 'active', expiresAt: null });
      s.control.listIncomplete();
    }],
    ['no master', (s) => {
      s.control.keys.set('key_1', { id: 'key_1', name: 'one', hint: hintOf('AAA1'), status: 'active', expiresAt: null });
      s.master.mode = 'none';
    }],
    ...['', '.', '..'].map((id): [string, (s: SpareWorld) => void] => [`the id '${id}', which cannot be a path segment`, (s) => {
      s.control.keys.set(id, { id, name: 'one', hint: hintOf('AAA1'), status: 'active', expiresAt: null });
    }]),
  ];
  for (const [name, arrange] of cases) {
    const s = await world(t, { bound: true });
    arrange(s);
    const keyref = seedKey(s.w, { name: 'APP', class: 'admin' });
    s.verifier.accepted.add(app('AAA1'));
    const reply = await send(s.w, await openTask(s.w, keyref), { values: [app('AAA1')] });
    assert.deepEqual(resultsOf(reply), [held(0, 'unbound')], name);
    assert.deepEqual(rowsOf(s.w, keyref).map((r) => [r.platformKeyId, r.expiresAt]), [[null, null]], name);
    if (name === 'no master') assert.equal(s.control.listings, 0, 'no master: no listing');
  }
});

test('KBOX-69 a listed name starting kbox_ refuses the value reserved_name; an expiry earlier than now plus grace plus 2 days refuses it expires_soon, and one at that time is bound', async (t) => {
  const { w, control, verifier } = await world(t, { bound: true });
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const limit = w.clock.now() + 3600_000 + 2 * DAY;
  control.keys.set('key_1', { id: 'key_1', name: 'kbox_rotation', hint: hintOf('AAA1'), status: 'active', expiresAt: null });
  control.keys.set('key_2', { id: 'key_2', name: 'soon', hint: hintOf('BBB2'), status: 'active', expiresAt: limit - 1 });
  control.keys.set('key_3', { id: 'key_3', name: 'just', hint: hintOf('CCC3'), status: 'active', expiresAt: limit });
  verifier.accepted.add(app('AAA1')).add(app('BBB2')).add(app('CCC3'));
  const reply = await send(w, await openTask(w, keyref), { values: [app('AAA1'), app('BBB2'), app('CCC3')] });
  assert.deepEqual(resultsOf(reply), [refused(0, 'reserved_name'), refused(1, 'expires_soon'), held(2)]);
  assert.deepEqual(rowsOf(w, keyref).map((s) => [s.platformKeyId, s.expiresAt]), [['key_3', limit]]);
});

test('KBOX-69 a value whose one listed key a live spare already holds (spare_id_live) is held unbound, never a 409 for the submit', async (t) => {
  const { w, control, verifier } = await world(t, { bound: true });
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  // A live spare bound to key_1 whose own value does not fit key_1's hint, so the reverse check passes and the store meets the live id.
  w.rotation.spares.insert({ keyref, value: Buffer.from(app('ZZZ9', 's')), pasteId: 'apr_seededseededseed', platformKeyId: 'key_1' });
  control.keys.set('key_1', { id: 'key_1', name: 'one', hint: hintOf('AAA1'), status: 'active', expiresAt: null });
  verifier.accepted.add(app('AAA1'));
  const reply = await send(w, await openTask(w, keyref), { values: [app('AAA1')] });
  assert.equal(reply.status, 200, reply.body);
  assert.deepEqual(resultsOf(reply), [held(0, 'unbound')]);
  assert.deepEqual(rowsOf(w, keyref).map((s) => s.platformKeyId), ['key_1', null]);
});

test('KBOX-72 KBOX-69 a master that cannot be read fails the submit: the throw is never relabelled as unbound, and the value is not stored', async (t) => {
  const { w, verifier, master } = await world(t, { bound: true });
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  master.mode = 'unreadable';
  const reply = await send(w, id, { values: [app('AAA1')] });
  assert.equal(reply.status, 500, reply.body);
  assert.equal(reply.body.includes('unbound'), false);
  assert.deepEqual(rowsOf(w, keyref), []);
  assert.deepEqual(filesOf(w, keyref), []);
  assert.equal(await stillPending(w, id), true);
});

test('KBOX-72 a Stripe spare is never bound and no listing is made', async (t) => {
  const { w, control, verifier } = await world(t, { bound: true });
  const keyref = seedKey(w, { name: 'STRIPE_KEY', platform: STRIPE, class: 'admin', gens: [{ gen: 1, status: 'current', value: restricted('CUR1') }] });
  verifier.accepted.add(restricted('SPA1'));
  const reply = await send(w, await openTask(w, keyref), { values: [restricted('SPA1')] });
  assert.deepEqual(resultsOf(reply), [held(0, 'unbound')]);
  assert.equal(control.listings, 0);
});

// --- several submits, records, events ----------------------------------------------------------------------------------------------

test('KBOX-69 two submits on one task hold values from both and emit no approval.decided between them; finished settles the task with exactly one', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1')).add(app('BBB2')).add(app('CCC3'));
  const one = await send(w, id, { values: [app('AAA1'), app('BBB2')] });
  assert.equal((one.json() as { held_total: number }).held_total, 2);
  const two = await send(w, id, { values: [app('CCC3')] });
  assert.equal((two.json() as { held_total: number }).held_total, 3);
  assert.deepEqual(decidedEvents(w, id), []);
  const { view } = await render(w, id);
  assert.ok(view.lines.includes('Held 3 spare keys. Paste more, or tap Finished.'), view.lines.join('\n'));
  const done = await send(w, id, { finished: true });
  assert.equal(done.status, 200, done.body);
  assert.equal(await stillPending(w, id), false);
  assert.deepEqual(decidedEvents(w, id).map((e) => e.data['decision']), ['approved']);
  assert.equal(rowsOf(w, keyref).length, 3);
});

test('KBOX-50 KBOX-69 each submit appends spares.pasted with its counts under the keyref and approval.decided with the approver as actor', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  await send(w, id, { values: [app('AAA1'), 'sk-ant-short'] });
  await send(w, id, { values: ['sk-ant-short'] });
  const rows = w.parts.audit.read(0).entries;
  assert.deepEqual(rows.filter((r) => r.action === 'spares.pasted').map((r) => [r.ref, r.detail]), [
    [keyref, { paste_id: id, held: 1, refused: 1 }],
    [keyref, { paste_id: id, held: 0, refused: 1 }],
  ]);
  assert.deepEqual(rows.filter((r) => r.action === 'approval.decided' && r.ref === id).map((r) => [r.actor, r.detail]), [
    [w.ownerId, { decision: 'approved' }],
    [w.ownerId, { decision: 'approved' }],
  ]);
});

test('KBOX-69 KBOX-2 the canary value is absent from every response, audit row, event and push', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const c = canary(16);
  const value = app(Buffer.from(c.bytes).toString('hex'));
  verifier.accepted.add(value);
  const id = await openTask(w, keyref);
  const page = await render(w, id);
  const first = await send(w, id, { values: [value, value] });
  const refusedAll = await send(w, id, { values: [value] });
  const finished = await send(w, id, { finished: true });
  assert.equal(rowsOf(w, keyref).length, 1, 'the value is held');
  c.assertAbsent({
    page: page.body,
    'first submit': first.body,
    'refused submit': refusedAll.body,
    finished: finished.body,
    events: JSON.stringify(w.parts.events.after(0)),
    audit: JSON.stringify(w.parts.audit.read(0).entries),
    push: JSON.stringify(w.push.sent),
    journal: w.journal.join('\n'),
  });
});

// --- a task settles exactly once; a step failure part way through a submit; a demoted key -----------------------------------------------

const executedEvents = (w: RoutesWorld, id: string) => w.parts.events.after(0).filter((e) => e.kind === 'approval.executed' && e.data['approval_id'] === id);
const auditsOf = (w: RoutesWorld, action: string, subject: string) => w.parts.audit.read(0).entries.filter((r) => r.action === action && r.ref === subject);

test('KBOX-69 two overlapping submits that together fill the pool settle the task once: exactly one approval.decided and one approval.executed', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  fill(w, keyref, POOL_MAX - 2);
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1')).add(app('BBB2')).add(app('CCC3'));
  verifier.hold();
  const two = send(w, id, { values: [app('BBB2'), app('CCC3')] });
  await waitUntil(() => verifier.seen.length === 1, 'the two-value submit to reach the verifier');
  const one = send(w, id, { values: [app('AAA1')] });
  await waitUntil(() => verifier.seen.length === 2, 'the one-value submit to reach the verifier');
  verifier.release();
  // The second value of the two-value submit, if it gets as far as the verifier, waits until both first values are stored.
  verifier.hold();
  await waitUntil(() => rowsOf(w, keyref).length === POOL_MAX, 'the pool to fill');
  verifier.release();
  const replies = await Promise.all([two, one]);
  assert.deepEqual(replies.map((r) => r.status), [200, 200]);
  assert.equal(rowsOf(w, keyref).length, POOL_MAX);
  assert.equal(await stillPending(w, id), false);
  assert.deepEqual(decidedEvents(w, id).map((e) => e.data['decision']), ['approved']);
  assert.deepEqual(executedEvents(w, id).map((e) => [e.data['result'], e.data['reason_code']]), [['done', 'ok']]);
  assert.equal(auditsOf(w, 'approval.executed', id).length, 1);
});

test('KBOX-69 finished lands while another submit is in flight and that submit then fills the pool: the task settles once, with one approval.decided and one approval.executed', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  fill(w, keyref, POOL_MAX - 1);
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  verifier.hold();
  const inFlight = send(w, id, { values: [app('AAA1')] });
  await waitUntil(() => verifier.seen.length === 1, 'the submit to reach the verifier');
  const done = await send(w, id, { finished: true });
  assert.equal(done.status, 200, done.body);
  verifier.release();
  const reply = await inFlight;
  assert.equal(reply.status, 200, reply.body);
  assert.deepEqual(resultsOf(reply), [held(0, 'unbound')]);
  assert.deepEqual(decidedEvents(w, id).map((e) => e.data['decision']), ['approved']);
  assert.deepEqual(executedEvents(w, id).map((e) => [e.data['result'], e.data['reason_code']]), [['done', 'ok']]);
  assert.equal(auditsOf(w, 'approval.executed', id).length, 1);
});

test('KBOX-69 a step that throws after earlier values were held keeps them, records the submit for them, leaves the task pending and answers 500', async (t) => {
  const { w, verifier, master } = await world(t, { bound: true });
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1')).add(app('BBB2'));
  master.unreadableFrom = 2;
  const reply = await send(w, id, { values: [app('AAA1'), app('BBB2')] });
  assert.equal(reply.status, 500, reply.body);
  assert.equal(reply.body.includes('unbound'), false, 'the throw is not turned into a value\'s outcome');
  assert.equal(rowsOf(w, keyref).length, 1, 'the first value stays held');
  assert.deepEqual(filesOf(w, keyref), [1]);
  assert.deepEqual(auditsOf(w, 'spares.pasted', keyref).map((r) => r.detail), [{ paste_id: id, held: 1, refused: 0 }]);
  assert.deepEqual(auditsOf(w, 'approval.decided', id).map((r) => [r.actor, r.detail]), [[w.ownerId, { decision: 'approved' }]]);
  assert.equal(await stillPending(w, id), true);
  assert.deepEqual(decidedEvents(w, id), []);
});

test('KBOX-69 a submit whose held values filled the pool settles the task done before a later value\'s throw goes out', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  fill(w, keyref, POOL_MAX - 1);
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  verifier.withdrawAfter = 1;
  const reply = await send(w, id, { values: [app('AAA1'), app('BBB2')] });
  assert.equal(reply.status, 422, reply.body);
  assert.match(reply.body, /"no_verifier"/);
  assert.equal(rowsOf(w, keyref).length, POOL_MAX);
  assert.equal(await stillPending(w, id), false);
  assert.deepEqual(decidedEvents(w, id).map((e) => e.data['decision']), ['approved']);
  assert.deepEqual(executedEvents(w, id).map((e) => [e.data['result'], e.data['reason_code']]), [['done', 'ok']], 'the task is done, not failed');
});

test('KBOX-58 KBOX-69 a verifier that is gone part way through a submit (rejected no_verifier) settles the task failed, keeps the values held before it and records the submit', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  verifier.withdrawAfter = 1;
  const reply = await send(w, id, { values: [app('AAA1'), app('BBB2')] });
  assert.equal(reply.status, 422, reply.body);
  assert.match(reply.body, /"no_verifier"/);
  assert.equal(rowsOf(w, keyref).length, 1, 'the first value stays held');
  assert.equal(await stillPending(w, id), false);
  assert.deepEqual(executedEvents(w, id).map((e) => [e.data['result'], e.data['reason_code']]), [['failed', 'no_verifier']]);
  assert.deepEqual(decidedEvents(w, id), []);
  assert.deepEqual(auditsOf(w, 'spares.pasted', keyref).map((r) => r.detail), [{ paste_id: id, held: 1, refused: 0 }]);
});

test('KBOX-69 a submit for a key demoted from admin since the task opened is refused pool_class whole: the task settles failed and nothing is stored', async (t) => {
  const { w, verifier } = await world(t);
  const keyref = seedKey(w, { name: 'APP', class: 'admin' });
  const id = await openTask(w, keyref);
  verifier.accepted.add(app('AAA1'));
  const key = w.parts.meta.snapshot().keys.find((k) => k.keyref === keyref);
  assert.ok(key);
  w.parts.meta.putKey({ ...key, class: 'ordinary' });
  const reply = await send(w, id, { values: [app('AAA1')] });
  assert.equal(reply.status, 422, reply.body);
  assert.match(reply.body, /"pool_class"/);
  assert.deepEqual(rowsOf(w, keyref), []);
  assert.deepEqual(filesOf(w, keyref), []);
  assert.deepEqual(verifier.seen, []);
  assert.equal(await stillPending(w, id), false);
  assert.deepEqual(executedEvents(w, id).map((e) => [e.data['result'], e.data['reason_code']]), [['failed', 'pool_class']]);
});

test('KBOX-62 KBOX-69 approving a deletion of the key expires its pending add_spares task when the deletion opens, through the real executor', async (t) => {
  const w = await deleteWorld(t);
  const keyref = await w.addKey();
  const task = w.rotation.paste.open({ action: { kind: 'add_spares', keyref }, requester: { kind: 'box' } });
  w.platform.answer = 200;
  await w.approveDelete(keyref);
  assert.equal(w.rotation.paste.hasPending(task.slot), false);
  assert.equal((w.parts.db.prepare('SELECT status FROM paste_tasks WHERE paste_id = ?').get(task.paste_id) as { status: string }).status, 'expired');
  assert.ok(w.events('approval.decided').some((e) => e['approval_id'] === task.paste_id && e['decision'] === 'expired'));
});
