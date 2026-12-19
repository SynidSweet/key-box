// KBOX-12 (revision 8): the value checks of a paste are the floor, the shape, kind (`wrong_kind`), duplicate (`duplicate`, `cannot_compare`) and then
// the verifier; KBOX-40 (revision 8): the Anthropic entry declares `valueIsMaster`. Real core, real approver proofs, the real Anthropic and Stripe
// entries over their fake platforms, the real file vault. Values are synthetic (`kbox-test` filler). Helpers are copied from paste-platforms.test.ts.
import assert from 'node:assert/strict';
import { chmodSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { createAnthropicEntry } from '../src/platforms/anthropic/index.ts';
import { createStripeEntry } from '../src/platforms/stripe/index.ts';
import type { PlatformEntry } from '../src/ports/platform.ts';
import type { KeyClass } from '../src/ports/types.ts';
import { checkHeld } from '../src/shell/held-values.ts';
import type { HeldValuesDeps } from '../src/shell/held-values.ts';
import { createDeletionStore, isDeleting } from '../src/shell/deletion-store.ts';
import type { PlatformSource } from '../src/shell/rotation-ports.ts';
import { adapterHttpTo, bytesOf } from './kit/index.ts';
import { fakeAnthropic } from './fakes/anthropic-api.ts';
import type { FakeAnthropic } from './fakes/anthropic-api.ts';
import type { Teardown } from './fakes/loopback.ts';
import { sourceOf } from './fakes/platform-entry.ts';
import { fakeStripe } from './fakes/stripe-api.ts';
import type { FakeStripe } from './fakes/stripe-api.ts';
import { routesWorld } from './support/routes-world.ts';
import type { PasteView, RoutesWorld } from './support/routes-world.ts';

// --- fixtures (copied from paste-platforms.test.ts) -----------------------------------------------------------------------

const ordinary = (tag: string): string => `sk-ant-api03-kbox-test-${'x'.repeat(40)}${tag}`;
const ADMIN_PREFIX = 'sk-ant-admin01-';
const admin = (tag: string): string => `${ADMIN_PREFIX}kbox-test-${'y'.repeat(40)}${tag}`;
const restricted = (tag: string): string => `rk_live_kbox${'T'.repeat(30)}${tag}`;

const HOST_SOURCE = (entries: readonly PlatformEntry[]) => (real: PlatformSource): PlatformSource => {
  const own = sourceOf(entries);
  return { ...real, platform: (id) => own.platform(id) ?? real.platform(id) };
};

interface World {
  readonly w: RoutesWorld;
  readonly api: FakeAnthropic;
  readonly stripeApi: FakeStripe;
}
async function world(t: Teardown & Parameters<typeof routesWorld>[0]): Promise<World> {
  const api = await fakeAnthropic(t);
  const stripeApi = await fakeStripe(t);
  const entries = [createAnthropicEntry({ http: adapterHttpTo(api) }), createStripeEntry({ http: adapterHttpTo(stripeApi) })];
  const w = await routesWorld(t, { source: HOST_SOURCE(entries) });
  return { w, api, stripeApi };
}

const ANTHROPIC = 'anthropic';
const refOf = (name: string, platform = ANTHROPIC): string => `${platform}/shop/${name}`;
const REQUESTER = { kind: 'token', label: 'mission-control' } as const;

/** A key the box holds, put straight into the stores: one file and one row per generation (`rows: false` leaves the row out: a failed store). */
function seedKey(w: RoutesWorld, o: { readonly name: string; readonly platform?: string; readonly class: KeyClass; readonly gens: readonly { readonly gen: number; readonly status: 'current' | 'grace' | 'pending'; readonly value: string; readonly row?: boolean }[] }): string {
  const platform = o.platform ?? ANTHROPIC;
  const keyref = refOf(o.name, platform);
  const current = o.gens.find((g) => g.status === 'current')?.gen ?? 1;
  w.parts.meta.putKey({
    keyref,
    platform,
    name: o.name,
    projects: ['shop'],
    class: o.class,
    status: 'works',
    gen_current: current,
    schedule: { rotate_every_days: 90, grace_hours: 1, next_due_at: null, expires_at: null },
    coverage: null,
    last_use_at: null,
  });
  w.rotation.store.putKeyInfo(keyref, { scopeItems: o.class === 'master' ? ['admin'] : ['read'], location: {}, rotatedAt: w.clock.now(), markAdmin: o.class === 'admin' });
  for (const g of o.gens) {
    w.parts.vault.put(keyref, g.gen, Buffer.from(g.value));
    if (g.row !== false) w.rotation.store.putGen({ keyref, gen: g.gen, status: g.status, platformKeyId: null, location: {} });
  }
  return keyref;
}
const current = (value: string): { gen: 1; status: 'current'; value: string } => ({ gen: 1, status: 'current', value });

const rotateTask = (w: RoutesWorld, keyref: string): string => w.rotation.paste.open({ action: { kind: 'rotate_key', keyref }, requester: REQUESTER }).paste_id;
const addTask = (w: RoutesWorld, o: { readonly platform?: string; readonly name: string; readonly items: string[]; readonly markAdmin?: boolean }): string =>
  w.rotation.paste.open({ action: { kind: 'add_key', platform: o.platform ?? ANTHROPIC, name: o.name, projects: ['shop'], scope: { items: o.items }, ...(o.markAdmin === true ? { mark_admin: true } : {}) }, requester: REQUESTER }).paste_id;

/** One paste through the real route with a fresh page and proof. */
async function post(w: RoutesWorld, id: string, value: string): Promise<{ status: number; body: string }> {
  const cookie = await w.view();
  const page = await w.call(`/p/${id}`, { cookie });
  assert.equal(page.status, 200, page.body);
  const posted = await w.call(`/p/${id}`, { json: { value, proof: w.pasteProof(page.json() as PasteView) }, cookie });
  return { status: posted.status, body: posted.body };
}
const surfaceCounts = (w: RoutesWorld): { events: number; audit: number } => ({ events: w.parts.events.after(0).length, audit: w.parts.audit.read(0).entries.length });
const stillPending = async (w: RoutesWorld, id: string): Promise<boolean> => (await w.call(`/p/${id}`, { cookie: await w.view() })).status === 200;

/**
 * A refused paste: 422 with the code, no value in the answer, the event stream or the audit log, no event or audit row beyond what a plain
 * `too_short` refusal writes (the route's own), nothing stored for the key, the task still open.
 */
async function assertRefused(w: RoutesWorld, id: string, value: string, code: string, stored: () => string): Promise<void> {
  const baseline = await (async () => {
    const before = surfaceCounts(w);
    await post(w, id, 'x');
    const after = surfaceCounts(w);
    return { events: after.events - before.events, audit: after.audit - before.audit };
  })();
  const storedBefore = stored();
  const before = surfaceCounts(w);
  const reply = await post(w, id, value);
  const after = surfaceCounts(w);
  assert.equal(reply.status, 422, reply.body);
  assert.match(reply.body, new RegExp(code));
  assert.deepEqual({ events: after.events - before.events, audit: after.audit - before.audit }, baseline, 'no event or audit row beyond the route\'s own');
  assert.equal(stored(), storedBefore, 'nothing stored');
  assert.equal(await stillPending(w, id), true, 'the task is still open');
  const surfaces = JSON.stringify([reply.body, w.parts.events.after(0), w.parts.audit.read(0).entries]);
  assert.equal(surfaces.includes(value), false, 'the pasted bytes are in no answer body, event or audit row');
}
/** What the vault and the rows hold for a key: a refusal changes neither. */
const storedOf = (w: RoutesWorld, keyref: string) => (): string => JSON.stringify([w.parts.vault.generations(keyref), w.rotation.store.gens(keyref), w.rotation.store.key(keyref)?.genCurrent]);

// --- duplicate: refusals --------------------------------------------------------------------------------------------------------

test('KBOX-12 a rotation paste equal to the key\'s current value is refused duplicate, the verifier is not asked, nothing is stored and the task stays open', async (t) => {
  const { w, api } = await world(t);
  const same = ordinary('SAME');
  api.add(same, 'held');
  const keyref = seedKey(w, { name: 'A', class: 'ordinary', gens: [current(same)] });
  const id = rotateTask(w, keyref);
  const calls = api.log.length;
  await assertRefused(w, id, same, 'duplicate', storedOf(w, keyref));
  assert.equal(api.log.length, calls, 'the verifier fake saw no call');
});

test('KBOX-12 a rotation paste equal to one of the key\'s grace values is refused duplicate', async (t) => {
  const { w, api } = await world(t);
  const old = ordinary('OLD1');
  api.add(old, 'old');
  const keyref = seedKey(w, { name: 'A', class: 'ordinary', gens: [{ gen: 1, status: 'grace', value: old }, { gen: 2, status: 'current', value: ordinary('NEW2') }] });
  await assertRefused(w, rotateTask(w, keyref), old, 'duplicate', storedOf(w, keyref));
  assert.equal(api.log.length, 0);
});

test('KBOX-12 a paste equal to another same-platform key\'s current value is refused duplicate, for a new key and for a rotation', async (t) => {
  const { w, api } = await world(t);
  const held = ordinary('HELD');
  api.add(held, 'held');
  const other = seedKey(w, { name: 'OTHER', class: 'ordinary', gens: [current(held)] });
  const mine = seedKey(w, { name: 'MINE', class: 'ordinary', gens: [current(ordinary('MINE'))] });
  await assertRefused(w, rotateTask(w, mine), held, 'duplicate', storedOf(w, mine));
  const newKey = refOf('NEWADM');
  await assertRefused(w, addTask(w, { name: 'NEWADM', items: ['read'], markAdmin: true }), held, 'duplicate', () => JSON.stringify([w.rotation.store.keyExists(newKey), w.parts.vault.generations(newKey)]));
  assert.equal(JSON.stringify(storedOf(w, other)()).includes('HELD'), false);
  assert.equal(api.log.length, 0);
});

test('KBOX-12 a paste equal to the value of a key being deleted is refused duplicate (its row stays until the erase)', async (t) => {
  const { w, api } = await world(t);
  const held = ordinary('DYNG');
  api.add(held, 'dying');
  const dying = seedKey(w, { name: 'DYING', class: 'ordinary', gens: [current(held)] });
  const mine = seedKey(w, { name: 'MINE', class: 'ordinary', gens: [current(ordinary('MINE'))] });
  const id = rotateTask(w, mine);
  createDeletionStore(w.parts.db, w.clock, w.parts.hub).open({ approvalId: 'apr_del', keyref: dying, platform: ANTHROPIC, runId: 'run_del', gen: 1, intentName: 'intent-del' });
  assert.equal(isDeleting(w.parts.db, dying), true, 'the key is really in its being-deleted state');
  await assertRefused(w, id, held, 'duplicate', storedOf(w, mine));
});

test('KBOX-12 a pending generation of a key counts as held: a paste equal to it is refused duplicate', async (t) => {
  const { w, api } = await world(t);
  const pending = ordinary('PEND');
  api.add(pending, 'pending');
  seedKey(w, { name: 'OTHER', class: 'ordinary', gens: [current(ordinary('CURR')), { gen: 2, status: 'pending', value: pending }] });
  const mine = seedKey(w, { name: 'MINE', class: 'ordinary', gens: [current(ordinary('MINE'))] });
  await assertRefused(w, rotateTask(w, mine), pending, 'duplicate', storedOf(w, mine));
});

test('KBOX-12 a generation file the vault cannot lend gives cannot_compare, and the same paste passes once the file is readable again', async (t) => {
  const { w, api } = await world(t);
  const fresh = ordinary('FRSH');
  api.add(fresh, 'fresh');
  const other = seedKey(w, { name: 'OTHER', class: 'ordinary', gens: [current(ordinary('OTHR'))] });
  const mine = seedKey(w, { name: 'MINE', class: 'ordinary', gens: [current(ordinary('MINE'))] });
  const file = join(w.stateDir, 'vault', ...other.split('/'), '1');
  chmodSync(file, 0o000);
  try {
    const id = rotateTask(w, mine);
    await assertRefused(w, id, fresh, 'cannot_compare', storedOf(w, mine));
    assert.equal(api.log.length, 0, 'the verifier was not asked');
    chmodSync(file, 0o600);
    assert.equal((await post(w, id, fresh)).status, 201);
    await w.rotation.orchestrator.idle();
  } finally {
    chmodSync(file, 0o600);
  }
});

test('KBOX-12 order: a value of the wrong kind that is also held answers wrong_kind (kind comes before duplicate)', async (t) => {
  const { w } = await world(t);
  const held = admin('HELD');
  seedKey(w, { name: 'OTHER', class: 'ordinary', gens: [current(held)] });
  const mine = seedKey(w, { name: 'MINE', class: 'ordinary', gens: [current(ordinary('MINE'))] });
  await assertRefused(w, rotateTask(w, mine), held, 'wrong_kind', storedOf(w, mine));
});

test('KBOX-12 order: the floor comes before the shape and the shape before the kind (a short wrong-kind value answers too_short, a badly shaped wrong-kind value bad_shape)', async (t) => {
  const { w } = await world(t);
  const mine = seedKey(w, { name: 'MINE', class: 'ordinary', gens: [current(ordinary('MINE'))] });
  const id = rotateTask(w, mine);
  await assertRefused(w, id, ADMIN_PREFIX.slice(0, 14), 'too_short', storedOf(w, mine));
  await assertRefused(w, id, `${ADMIN_PREFIX}${'!'.repeat(40)}`, 'bad_shape', storedOf(w, mine));
});

// --- duplicate: positive controls -----------------------------------------------------------------------------------------------

test('KBOX-12 control: a value held only by a key of another platform is accepted (the walk is per platform)', async (t) => {
  const { w, api } = await world(t);
  const value = ordinary('ELSE');
  api.add(value, 'new');
  seedKey(w, { name: 'THERE', platform: 'stripe', class: 'admin', gens: [current(value)] });
  const id = addTask(w, { name: 'NEWADM', items: ['read'], markAdmin: true });
  const reply = await post(w, id, value);
  assert.equal(reply.status, 201, reply.body);
  assert.equal(Buffer.from(await bytesOf(w.parts.vault.lend(refOf('NEWADM'), 1))).toString('utf8'), value);
  await w.rotation.orchestrator.idle();
});

test('KBOX-12 control: after a store that failed between the vault put and the row, the same value pasted into the same key\'s task is accepted; beside another key, or below the top row, it is still held', async (t) => {
  const { w, api } = await world(t);
  const value = ordinary('LEFT');
  api.add(value, 'left');
  const mine = seedKey(w, { name: 'MINE', class: 'ordinary', gens: [current(ordinary('MINE')), { gen: 2, status: 'current', value, row: false }] });
  seedKey(w, { name: 'OTHER', class: 'ordinary', gens: [current(ordinary('OTHR')), { gen: 2, status: 'current', value: ordinary('LFT2'), row: false }] });
  const below = seedKey(w, { name: 'BELOW', class: 'ordinary', gens: [{ gen: 2, status: 'current', value: ordinary('BLW2') }, { gen: 1, status: 'current', value: ordinary('BLW1'), row: false }] });
  api.add(ordinary('LFT2'), 'other-left');
  api.add(ordinary('BLW1'), 'below-left');
  await assertRefused(w, rotateTask(w, below), ordinary('BLW1'), 'duplicate', storedOf(w, below));
  const beside = rotateTask(w, mine);
  assert.equal((await post(w, beside, value)).status, 201, 'the leftover of the key being rotated is not a held value');
  await w.rotation.orchestrator.idle();
  const second = addTask(w, { name: 'NEWADM', items: ['read'], markAdmin: true });
  await assertRefused(w, second, ordinary('LFT2'), 'duplicate', () => String(w.rotation.store.keyExists(refOf('NEWADM'))));
});

// --- kind: refusals and controls ------------------------------------------------------------------------------------------------

test('KBOX-12 KBOX-40 on Anthropic an admin-prefixed value is refused wrong_kind for a new admin-marked key and for a rotation of one', async (t) => {
  const { w, api } = await world(t);
  const value = admin('NEWV');
  api.admins.add(value);
  const keyref = seedKey(w, { name: 'APPADM', class: 'admin', gens: [current(ordinary('APP1'))] });
  await assertRefused(w, addTask(w, { name: 'NEWADM', items: ['read'], markAdmin: true }), value, 'wrong_kind', () => String(w.rotation.store.keyExists(refOf('NEWADM'))));
  await assertRefused(w, rotateTask(w, keyref), value, 'wrong_kind', storedOf(w, keyref));
  assert.equal(api.log.length, 0, 'the verifier fake saw no call');
});

test('KBOX-12 KBOX-40 on Anthropic an ordinary-prefixed value is refused wrong_kind for a new master and for a rotation of the master', async (t) => {
  const { w, api } = await world(t);
  const value = ordinary('ORDV');
  api.add(value, 'ordinary');
  const master = seedKey(w, { name: 'MASTER', class: 'master', gens: [current(admin('MST1'))] });
  await assertRefused(w, addTask(w, { name: 'NEWMASTER', items: ['admin'] }), value, 'wrong_kind', () => String(w.rotation.store.keyExists(refOf('NEWMASTER'))));
  await assertRefused(w, rotateTask(w, master), value, 'wrong_kind', storedOf(w, master));
  assert.equal(api.log.length, 0);
});

test('KBOX-12 KBOX-40 on Anthropic an admin-prefixed value is refused wrong_kind for a demoted master (its class is the stored one)', async (t) => {
  const { w, api } = await world(t);
  const value = admin('DEMV');
  api.admins.add(value);
  const demoted = seedKey(w, { name: 'DEMOTED', class: 'admin', gens: [current(ordinary('DEM1'))] });
  await assertRefused(w, rotateTask(w, demoted), value, 'wrong_kind', storedOf(w, demoted));
  assert.equal(api.log.length, 0);
});

test('KBOX-12 KBOX-40 control: on Anthropic an admin-prefixed value is accepted for a new master and for a rotation of the master', async (t) => {
  const { w, api } = await world(t);
  const first = admin('NMST');
  const second = admin('RMST');
  api.admins.add(first);
  api.admins.add(second);
  const added = await post(w, addTask(w, { name: 'NEWMASTER', items: ['admin'] }), first);
  assert.equal(added.status, 201, added.body);
  assert.equal(w.rotation.store.key(refOf('NEWMASTER'))?.class, 'master');
  await w.rotation.orchestrator.idle();
  const master = seedKey(w, { name: 'MASTER', class: 'master', gens: [current(admin('MST1'))] });
  api.admins.add(admin('MST1'));
  const rotated = await post(w, rotateTask(w, master), second);
  assert.equal(rotated.status, 201, rotated.body);
  await w.rotation.orchestrator.idle();
  assert.equal(Buffer.from(await bytesOf(w.parts.vault.lend(master, 2))).toString('utf8'), second);
});

test('KBOX-12 KBOX-40 control: on Anthropic an ordinary-prefixed value is accepted for a demoted master', async (t) => {
  const { w, api } = await world(t);
  const value = ordinary('DEMO');
  api.add(value, 'ordinary');
  const demoted = seedKey(w, { name: 'DEMOTED', class: 'admin', gens: [current(ordinary('DEM1'))] });
  const reply = await post(w, rotateTask(w, demoted), value);
  assert.equal(reply.status, 201, reply.body);
  await w.rotation.orchestrator.idle();
});

test('KBOX-40 the Anthropic entry reads a later admin version as master and an ordinary key as not; Stripe declares no valueIsMaster', () => {
  const entry = createAnthropicEntry({ http: { request: () => Promise.reject(new Error('no call')) } });
  assert.equal(entry.valueIsMaster?.('sk-ant-admin01-x'), true);
  assert.equal(entry.valueIsMaster?.('sk-ant-admin02-x'), true, 'a later version still reads as master');
  assert.equal(entry.valueIsMaster?.('sk-ant-api03-x'), false);
  assert.equal(entry.valueIsMaster?.('sk-ant-adm'), false, 'a prefix of the prefix is not master');
  assert.equal(createStripeEntry({ http: { request: () => Promise.reject(new Error('no call')) } }).valueIsMaster, undefined);
});

test('KBOX-12 control: on Stripe (no valueIsMaster) no kind refusal fires for an admin-marked key', async (t) => {
  const { w, stripeApi } = await world(t);
  const value = restricted('PSTD');
  stripeApi.allowed.set(value, new Set(['/v1/products']));
  const reply = await post(w, addTask(w, { platform: 'stripe', name: 'STRIPE_RK', items: ['products'], markAdmin: true }), value);
  assert.equal(reply.status, 201, reply.body);
  await w.rotation.orchestrator.idle();
});

// --- held-values.ts on its own port shapes ---------------------------------------------------------------------------------------

/** An in-memory store and vault: one key per entry, values by generation. A listed generation may fail to lend. */
function held(keys: Record<string, { platform: string; rows: number[]; files: Record<number, string | 'unreadable' | 'racing'> }>, journal: string[] = []): HeldValuesDeps {
  return {
    store: {
      keys: () => Object.entries(keys).map(([keyref, k]) => ({ keyref, platform: k.platform }) as never),
      gens: (keyref) => (keys[keyref]?.rows ?? []).map((gen) => ({ gen }) as never),
    },
    vault: {
      generations: (keyref) => Object.keys(keys[keyref]?.files ?? {}).map(Number),
      lend: (keyref, gen) => {
        const file = keys[keyref]?.files[gen];
        if (file === 'racing') throw new RangeError('unknown_key');
        return {
          use: (fn) => {
            if (file === 'unreadable' || file === undefined) return Promise.reject(new RangeError('read_failed'));
            const bytes = Uint8Array.from(Buffer.from(file));
            return fn(bytes).finally(() => bytes.fill(0));
          },
        };
      },
    },
    journal: (code) => void journal.push(code),
  };
}
const bytes = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s));

test('KBOX-12 held-values: equal bytes are duplicate, a longer or shorter or one-byte-different value is unique, and the extra values are compared too', async () => {
  const deps = held({ 'p/shop/A': { platform: 'p', rows: [1], files: { 1: 'secret-value-0001' } } });
  assert.equal(await checkHeld(deps, { platform: 'p', value: bytes('secret-value-0001') }), 'duplicate');
  assert.equal(await checkHeld(deps, { platform: 'p', value: bytes('secret-value-00011') }), 'unique');
  assert.equal(await checkHeld(deps, { platform: 'p', value: bytes('secret-value-000') }), 'unique');
  assert.equal(await checkHeld(deps, { platform: 'p', value: bytes('secret-value-0002') }), 'unique');
  assert.equal(await checkHeld(deps, { platform: 'q', value: bytes('secret-value-0001') }), 'unique', 'another platform');
  assert.equal(await checkHeld(deps, { platform: 'p', value: bytes('secret-value-0002'), extra: [bytes('secret-value-0002')] }), 'duplicate', 'an earlier value of the same submit');
  assert.equal(await checkHeld(deps, { platform: 'p', value: bytes('secret-value-0002'), extra: [bytes('other-value-00000')] }), 'unique');
});

test('KBOX-12 held-values: an unreadable generation or a retire racing the walk answers unreadable, the journal line names the keyref and generation and never a value', async () => {
  for (const fault of ['unreadable', 'racing'] as const) {
    const journal: string[] = [];
    const deps = held({ 'p/shop/A': { platform: 'p', rows: [1, 2], files: { 1: 'secret-value-0001', 2: fault } } }, journal);
    assert.equal(await checkHeld(deps, { platform: 'p', value: bytes('secret-value-0009') }), 'unreadable', fault);
    assert.equal(journal.length, 1);
    assert.match(journal[0] ?? '', /p\/shop\/A/);
    assert.match(journal[0] ?? '', /gen=2/);
    assert.equal(journal.join().includes('secret-value'), false);
  }
});

test('KBOX-12 held-values: a vault that cannot list a key\'s generations answers unreadable', async () => {
  const deps = held({ 'p/shop/A': { platform: 'p', rows: [1], files: { 1: 'secret-value-0001' } } });
  const failing: HeldValuesDeps = { ...deps, vault: { ...deps.vault, generations: () => { throw new RangeError('read_failed'); } } };
  assert.equal(await checkHeld(failing, { platform: 'p', value: bytes('secret-value-0009') }), 'unreadable');
});

test('KBOX-12 held-values: the stored copy is wiped once the comparison is made', async () => {
  const seen: Uint8Array[] = [];
  const deps = held({ 'p/shop/A': { platform: 'p', rows: [1], files: { 1: 'secret-value-0001' } } });
  const spying: HeldValuesDeps = { ...deps, vault: { ...deps.vault, lend: (keyref, gen) => ({ use: (fn) => deps.vault.lend(keyref, gen).use((b) => { seen.push(b); return fn(b); }) }) } };
  await checkHeld(spying, { platform: 'p', value: bytes('secret-value-0009') });
  assert.equal(seen.length, 1);
  assert.equal(seen[0]?.every((b) => b === 0), true);
});


test('KBOX-12 held-values: a store that cannot list its keys answers unreadable, the journal line holds no value', async () => {
  const journal: string[] = [];
  const deps = held({}, journal);
  const failing: HeldValuesDeps = { ...deps, store: { ...deps.store, keys: () => { throw new RangeError('db_closed'); } } };
  assert.equal(await checkHeld(failing, { platform: 'p', value: bytes('secret-value-0009') }), 'unreadable');
  assert.deepEqual(journal, ['held_values_unreadable keys']);
});

test('KBOX-12 held-values: a store that cannot list a key\'s generation rows answers unreadable, the journal line names the keyref and no value', async () => {
  const journal: string[] = [];
  const deps = held({ 'p/shop/A': { platform: 'p', rows: [1], files: { 1: 'secret-value-0001' } } }, journal);
  const failing: HeldValuesDeps = { ...deps, store: { ...deps.store, gens: () => { throw new RangeError('db_closed'); } } };
  assert.equal(await checkHeld(failing, { platform: 'p', value: bytes('secret-value-0009') }), 'unreadable');
  assert.deepEqual(journal, ['held_values_unreadable keyref=p/shop/A']);
});
