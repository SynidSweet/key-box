// The world the settle job's tests (KBOX-72, unit spare-inactive) run in: the production wiring (`openRotation` over a real core, a TimedClock and the
// real file vault), the real Anthropic entry with its verifier and spare control replaced by `PlatformVerifier` and `SettleControl`, and a fixture
// `unverified` list (which of the entry's probe ids are proven). The job is reached the two ways production reaches it: `rotation.tick()` and a
// spare submit through the real route. Values are synthetic (`kbox-test` filler). Run directly, this file does nothing.
import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import { createAnthropicEntry } from '../../src/platforms/anthropic/index.ts';
import { createStripeEntry } from '../../src/platforms/stripe/index.ts';
import type { PlatformEntry } from '../../src/ports/platform.ts';
import type { KeyClass, Lent } from '../../src/ports/types.ts';
import { ACTIVATION_SETTLE_MS, spareRef } from '../../src/pure/spares.ts';
import type { PlatformState } from '../../src/pure/spares.ts';
import type { PlatformSource } from '../../src/shell/rotation-ports.ts';
import type { NewSpare, Spare } from '../../src/shell/spare-store.ts';
import { fakeAnthropic } from '../fakes/anthropic-api.ts';
import type { FakeSpareKeyStatus } from '../fakes/anthropic-keys-admin.ts';
import type { Teardown } from '../fakes/loopback.ts';
import { sourceOf } from '../fakes/platform-entry.ts';
import { PlatformVerifier, SettleControl } from '../fakes/spare-inactive-platform.ts';
import { fakeStripe } from '../fakes/stripe-api.ts';
import { adapterHttpTo, waitUntil } from '../kit/index.ts';
import { routesWorld } from './routes-world.ts';
import type { PasteView, RoutesWorld } from './routes-world.ts';

export const HOUR = 3600_000;
export const ANTHROPIC = 'anthropic';
export const STRIPE = 'stripe';

/** An app key value; its 4-character tag ends it, so the platform's hint for it is the start and the tag. */
export const app = (tag: string, fill = 'x'): string => `sk-ant-api03-kbox-test-${fill.repeat(40)}${tag}`;
export const hintOf = (tag: string): string => `sk-ant-api03...${tag}`;
export const restricted = (tag: string): string => `rk_live_kbox${'T'.repeat(30)}${tag}`;

/** The probe ids of the real entry's spare control, by what each set lets the box do. */
export interface Probes {
  readonly bindsWith: readonly string[];
  readonly holdsInactive: readonly string[];
  /** Every id the real entry lists as unverified. */
  readonly unverified: readonly string[];
}

export interface SpareWorld {
  readonly w: RoutesWorld;
  readonly control: SettleControl;
  readonly verifier: PlatformVerifier;
  readonly probes: Probes;
  /** Which master the KBOX-57 choice gives: the one master, none, two (ambiguous), or one whose read fails inside `Lent.use` (the box's own store failing). */
  readonly master: { mode: 'one' | 'none' | 'ambiguous' | 'unreadable' };
  /** The Stripe entry's key, whose spares are never switched. */
  readonly stripeVerifier: PlatformVerifier;
}

/** A master whose read fails: the box's own store failing inside `Lent.use`, which no spare control answer stands for (KBOX-72). */
const unreadable: Lent = { use: () => Promise.reject(new Error('the master store failed')) };

/**
 * `proven` are the probe ids that leave the entry's `unverified` list (the fixture of one row of KBOX-72's outcome table): `probes.holdsInactive`
 * is "all six proven", `probes.bindsWith` is "bindsWith proven", none (the default) is the entry as shipped.
 */
export async function spareWorld(
  t: TestContext & Teardown,
  o: {
    readonly proven?: (probes: Probes) => readonly string[];
    readonly holdsInactive?: (probes: Probes) => readonly string[];
    /** A fixture entry in place of the Anthropic one once its verifier and spare control are replaced (KBOX-73: an entry that declares revoked evidence). */
    readonly entry?: (entry: PlatformEntry, fakes: { readonly control: SettleControl; readonly verifier: PlatformVerifier }) => PlatformEntry;
  } = {},
): Promise<SpareWorld> {
  const real = createAnthropicEntry({ http: adapterHttpTo(await fakeAnthropic(t)) });
  const spares = real.spares;
  assert.ok(spares !== undefined, 'the Anthropic entry declares spare control');
  const probes: Probes = { bindsWith: spares.bindsWith, holdsInactive: spares.holdsInactive, unverified: real.unverified };
  // `holdsInactive` replaces the spare control's own list (an entry that declares an empty one, or one lacking a `bindsWith` id).
  const control = new SettleControl({ bindsWith: probes.bindsWith, holdsInactive: o.holdsInactive?.(probes) ?? probes.holdsInactive });
  const verifier = new PlatformVerifier(control);
  const stripeControl = new SettleControl({ bindsWith: [], holdsInactive: [] });
  const stripeVerifier = new PlatformVerifier(stripeControl);
  const proven = new Set(o.proven?.(probes) ?? []);
  const anthropic: PlatformEntry = { ...real, verifier: verifier.verifier, spares: control, unverified: real.unverified.filter((p) => !proven.has(p)) };
  const entries: PlatformEntry[] = [
    o.entry?.(anthropic, { control, verifier }) ?? anthropic,
    { ...createStripeEntry({ http: adapterHttpTo(await fakeStripe(t)) }), verifier: stripeVerifier.verifier },
  ];
  const master: SpareWorld['master'] = { mode: 'one' };
  const w = await routesWorld(t, {
    source: (base: PlatformSource): PlatformSource => {
      const own = sourceOf(entries);
      return {
        ...base,
        platform: (id) => own.platform(id) ?? base.platform(id),
        master: (platform, at, items) => {
          if (master.mode === 'none') return { ok: false, code: 'no_master' };
          if (master.mode === 'ambiguous') return { ok: false, code: 'master_ambiguous' };
          if (master.mode === 'unreadable') return { ok: true, value: unreadable };
          return base.master(platform, at, items);
        },
      };
    },
  });
  control.masters.add(Buffer.from(w.platform.masterBytes).toString('utf8'));
  return { w, control, verifier, probes, master, stripeVerifier };
}

/** A key the box holds, put straight into the stores: one file and one row per generation. Grace is one hour. */
export function seedKey(w: RoutesWorld, o: { readonly name: string; readonly platform?: string; readonly class: KeyClass }): string {
  const platform = o.platform ?? ANTHROPIC;
  const keyref = `${platform}/shop/${o.name}`;
  const value = platform === STRIPE ? restricted('CUR1') : app(`C${o.name.slice(0, 3)}`, 'c');
  w.parts.meta.putKey({
    keyref,
    platform,
    name: o.name,
    projects: ['shop'],
    class: o.class,
    status: 'works',
    gen_current: 1,
    schedule: { rotate_every_days: 90, grace_hours: 1, next_due_at: null, expires_at: null },
    coverage: null,
    last_use_at: null,
  });
  w.rotation.store.putKeyInfo(keyref, { scopeItems: ['read'], location: {}, rotatedAt: w.clock.now(), markAdmin: o.class === 'admin' });
  w.parts.vault.put(keyref, 1, Buffer.from(value));
  w.rotation.store.putGen({ keyref, gen: 1, status: 'current', platformKeyId: null, location: {} });
  return keyref;
}

/** A key of the fake platform with the value `app(tag)`: the platform lists it and the verifier accepts the value while the key is active. Answers the value. */
export function plant(s: SpareWorld, tag: string, o: { readonly status?: FakeSpareKeyStatus; readonly id?: string } = {}): string {
  const id = o.id ?? `pk_${tag}`;
  const value = app(tag);
  s.control.keys.set(id, { id, name: `spare ${tag}`, hint: hintOf(tag), status: o.status ?? 'active', expiresAt: null });
  s.verifier.owner.set(value, id);
  return value;
}

/** A spare of the key holding `value`, bound to `id` (none: unbound) unless the options say otherwise; the row goes in through the store, never a paste. */
export function addSpare(s: SpareWorld, keyref: string, tag: string, o: Partial<Omit<NewSpare, 'keyref' | 'value'>> & { readonly bound?: boolean } = {}): Spare {
  const { bound, ...rest } = o;
  const id = `pk_${tag}`;
  return s.w.rotation.spares.insert({ keyref, value: Buffer.from(app(tag)), pasteId: 'apr_spares', ...(bound === false ? {} : { platformKeyId: id }), ...rest });
}

/** A planted platform key and a bound spare for it, the common case. */
export function addBound(s: SpareWorld, keyref: string, tag: string, o: { readonly status?: FakeSpareKeyStatus } = {}): Spare {
  plant(s, tag, o);
  return addSpare(s, keyref, tag);
}

export const spareOf = (s: SpareWorld, keyref: string, seq: number): Spare => {
  const row = s.w.rotation.spares.get(keyref, seq);
  assert.ok(row !== undefined, `spare ${seq} of ${keyref} has a row`);
  return row;
};

/** Sets the state a spare's row records (as the box last knew it), keeping its status. */
export function recordState(s: SpareWorld, spare: Spare, state: PlatformState): void {
  assert.equal(s.w.rotation.spares.setPlatformState(spare.keyref, spare.seq, { status: 'held' }, state), true);
}

/**
 * Works the job to its end the way the tick starts it (`rotation.tick()`), answering each wait the job makes on the clock: the start (a timer of
 * zero) first, then every `ACTIVATION_SETTLE_MS` the job waits. Answers how many waits it made.
 */
export async function settleByTick(s: SpareWorld): Promise<number> {
  s.w.rotation.tick();
  return finish(s);
}

/**
 * Starts the settle job as the tick does (`rotation.settle.start()`) but without the tick, so the tick's sweep (which marks a row whose file is gone
 * `lost`, KBOX-73) does not run, and works it to its end. Answers how many waits it made.
 */
export async function settleWithoutTick(s: SpareWorld): Promise<number> {
  s.w.rotation.settle.start();
  return finish(s);
}

/** Lets a job that has been started (by the tick or by a submit) run to its end, answering each wait it makes. */
export async function finish(s: SpareWorld): Promise<number> {
  const { clock } = s.w;
  // The job's start is a timer of zero: running it starts the job (the tick and a submit only ask for it).
  clock.advance(0);
  let ended = false;
  void s.w.rotation.idle().then(() => {
    ended = true;
  });
  // What stands on the clock now is not the job's: its own waits are the timers above this.
  const base = clock.pendingTimers;
  let waits = 0;
  for (;;) {
    await waitUntil(() => ended || clock.pendingTimers > base, 'the job to end or to wait on the clock');
    if (ended) return waits;
    waits += 1;
    clock.advance(ACTIVATION_SETTLE_MS);
  }
}

export const filesOf = (w: RoutesWorld, keyref: string): readonly number[] => w.parts.vault.generations(spareRef(keyref));
export const notices = (w: RoutesWorld, code: string): number => w.parts.events.after(0).filter((e) => e.kind === 'box.notice' && e.data['code'] === code).length;
export const audited = (w: RoutesWorld, action: string) => w.parts.audit.read(0).entries.filter((e) => e.action === action);

// --- the paste route ----------------------------------------------------------------------------------------------------------------

export async function openTask(w: RoutesWorld, keyref: string): Promise<string> {
  const reply = await w.api('/api/spares', { json: { keyref } });
  assert.equal(reply.status, 202, reply.body);
  return (reply.json() as { paste_task_id: string }).paste_task_id;
}

/** One submit through the real route with a fresh page and proof. */
export async function send(w: RoutesWorld, id: string, body: { readonly values: readonly string[] } | { readonly finished: true }) {
  const cookie = await w.view();
  const page = await w.call(`/p/${id}`, { cookie });
  assert.equal(page.status, 200, page.body);
  const view = page.json() as PasteView;
  return w.call(`/p/${id}`, { json: { ...body, proof: w.pasteProof(view) }, cookie });
}
