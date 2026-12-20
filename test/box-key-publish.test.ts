// KBOX-55, KBOX-17 (revision 9): the run of the box's own Google signing key uploads its JWKS to the provider. N' is published in `issuing`
// (N and N', before any proof) and retried until opened_at + lead/2; N is retired in `revoking` (N' only), after its value is deleted, and
// retried with the S-249 backoff. The real Google entry runs over the fake Google with its uploads held, so STS takes a set only when
// the test says so; the FakeClock drives every wait.
import assert from 'node:assert/strict';
import { createECDH, createHash } from 'node:crypto';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { BoxIdentity, PlatformEntry, RegistryDeps } from '../src/ports/platform.ts';
import { VaultError } from '../src/pure/errors.ts';
import { createGoogleEntry } from '../src/platforms/google/index.ts';
import { BOX_SUBJECT } from '../src/platforms/google/oidc.ts';
import { ensureBoxKeys } from '../src/shell/box-keys.ts';
import { identityRoutes } from '../src/shell/identity-routes.ts';
import { createPlatformSource } from '../src/shell/platform-source.ts';
import type { PlatformSource } from '../src/shell/rotation-ports.ts';
import { fakeGoogle } from './fakes/google.ts';
import type { FakeGoogle, GoogleRequest, Override, TrustedJwk } from './fakes/google.ts';
import { rotationWorld } from './support/rotation-world.ts';
import type { RotationWorld } from './support/rotation-world.ts';
import { adapterHttpTo, seededRandom } from './kit/index.ts';

const BOX_REF = 'google/p/OIDC_SIGNING_KEY';
const AUDIENCE = '//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/kbox-pool/providers/kbox-prov';
const WIF = 'p-wif01';
const IDENTITY: BoxIdentity = { issuer: 'https://keys.box.example', audience: AUDIENCE, wifProject: WIF };
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
/** KBOX-55 "The lead": JWKS_PUBLISH_LEAD_MS is 24 hours. */
const LEAD = 24 * HOUR;
/** The box key's grace (KBOX-55 creation: `grace_hours` 1). */
const GRACE = HOUR;
const UNAVAILABLE: Override = { kind: 'status', status: 503, body: '{}' };

interface PublicJwk extends TrustedJwk {
  readonly alg: 'ES256';
  readonly use: 'sig';
}

/** The public JWK of a scalar given as 43 base64url characters, computed here (RFC 7638 thumbprint as kid), independent of src. */
function jwkOf(text: string): PublicJwk {
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from(text, 'base64url'));
  const point = ecdh.getPublicKey();
  const x = point.subarray(1, 33).toString('base64url');
  const y = point.subarray(33, 65).toString('base64url');
  const kid = createHash('sha256').update(`{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`).digest('base64url');
  return { kty: 'EC', crv: 'P-256', x, y, kid, alg: 'ES256', use: 'sig' };
}

interface World {
  readonly w: RotationWorld;
  readonly google: FakeGoogle;
  /** Every platform the run asked the source for a master of (KBOX-55: never, for a box key). */
  readonly masterAsked: readonly string[];
  /** The JWKS core serves now (the identity route). */
  jwks(): Promise<{ readonly keys: readonly PublicJwk[] }>;
  /** The owner's first upload: from here STS takes exactly the keys the served JWKS lists. */
  ownerUploads(): Promise<void>;
  /** The text of a generation's value, or undefined once the vault holds it no more. */
  valueOf(gen: number): Promise<string | undefined>;
  /** The kid of a generation's value. */
  kidOf(gen: number): Promise<string>;
  gens(): readonly { readonly gen: number; readonly status: string }[];
  patches(): readonly GoogleRequest[];
  /** The kids of the keys in the last upload the provider accepted. */
  uploaded(): (string | undefined)[];
  /** STS exchanges signed with the generation's key. */
  stsWith(kid: string): number;
  /** Moves the clock forward a minute at a time, letting every run work at each step. */
  pass(ms: number): Promise<void>;
}

interface Options {
  /** What core hands the Google entry in place of the full set. */
  readonly identity?: BoxIdentity;
  readonly omitIdentityHttp?: boolean;
  readonly omitPublisher?: boolean;
  readonly federation?: boolean;
}

/**
 * The rotation world with the real google entry (with its identity, project, minted sink, stored-record reader and identity client over the
 * fake Google, whose uploads are held), the box key made as core makes it at start (generation 1 current), and no second master.
 */
async function world(t: TestContext, o: Options = {}): Promise<World> {
  const google = await fakeGoogle(t, { audience: AUDIENCE, issuer: IDENTITY.issuer, subject: BOX_SUBJECT, uploads: 'hold' });
  const sink = { add: () => undefined };
  const masterAsked: string[] = [];
  let real: PlatformSource | undefined;
  const now = (): PlatformSource => {
    if (real === undefined) throw new RangeError('kbox-test: the source is read before the world is built');
    return real;
  };
  const w = await rotationWorld(t, {
    ...(o.federation === false ? {} : { federation: { identity: IDENTITY, minted: sink } }),
    source: () => ({
      platform: (id) => now().platform(id),
      destination: (kind) => now().destination(kind),
      master: (platform, at, items) => {
        masterAsked.push(platform);
        return now().master(platform, at, items);
      },
      masters: (platform) => now().masters(platform),
    }),
  });
  const deps: RegistryDeps = {
    http: adapterHttpTo(google),
    clock: w.clock,
    identity: o.identity ?? IDENTITY,
    minted: sink,
    keyInfo: (keyref) => w.store.keyInfo(keyref),
    // KBOX-55: core marks the box key's current generation proven when STS accepts a mint's exchange.
    onExchanged: (keyref) => {
      const current = w.store.key(keyref)?.genCurrent;
      if (current !== undefined) w.store.markProved(keyref, current, w.clock.now());
    },
    ...(o.omitIdentityHttp === true ? {} : { identityHttp: adapterHttpTo(google) }),
  };
  const full = createGoogleEntry(deps);
  const { boxKeyPublisher, ...withoutPublisher } = full;
  const entry: PlatformEntry = o.omitPublisher === true ? withoutPublisher : full;
  void boxKeyPublisher;
  const built = createPlatformSource({ registry: [entry], meta: w.parts.meta, vault: w.parts.vault, keyInfo: (keyref) => w.store.keyInfo(keyref) });
  real = built;
  ensureBoxKeys({ registry: [entry], meta: w.parts.meta, vault: w.parts.vault, store: w.store, random: seededRandom(7), clock: w.clock, audit: w.parts.audit });
  w.build();
  const [, jwksRoute] = identityRoutes({ registry: [entry], source: built, meta: w.parts.meta, vault: w.parts.vault, generations: (keyref) => w.store.gens(keyref), issuer: IDENTITY.issuer });
  assert.ok(jwksRoute !== undefined);
  const jwks = async (): Promise<{ readonly keys: readonly PublicJwk[] }> => {
    const reply = await jwksRoute.run({ actor: 'box', source: { address: '203.0.113.9', network: '203.0.113.0/24' }, abort: new AbortController().signal, query: new URLSearchParams(), body: undefined, params: {}, cookie: undefined });
    assert.ok('json' in reply);
    return reply.json as { keys: PublicJwk[] };
  };
  const valueOf = async (gen: number): Promise<string | undefined> => {
    try {
      return await w.valueOf(BOX_REF, gen);
    } catch (error) {
      if (error instanceof VaultError && error.failure === 'unknown_key') return undefined;
      throw error;
    }
  };
  return {
    w,
    google,
    masterAsked,
    jwks,
    ownerUploads: async () => google.ownerUploads((await jwks()).keys),
    valueOf,
    kidOf: async (gen) => {
      const text = await valueOf(gen);
      assert.ok(text !== undefined, `generation ${gen} has a value`);
      return jwkOf(text).kid;
    },
    gens: () => w.store.gens(BOX_REF).map(({ gen, status }) => ({ gen, status })),
    patches: () => google.requests.filter((r) => r.method === 'PATCH'),
    uploaded: () => (google.lastUpload ?? []).map((k) => (typeof k['kid'] === 'string' ? k['kid'] : undefined)),
    stsWith: (kid) => google.stsKids().filter((k) => k === kid).length,
    async pass(ms) {
      const end = w.clock.now() + ms;
      while (w.clock.now() < end) {
        w.clock.advance(Math.min(MINUTE, end - w.clock.now()));
        await w.orch.idle();
      }
    },
  };
}

/** Starts a run of the box key as an approved request would, and lets it work until it waits. */
async function rotate(b: World): Promise<string> {
  const run = b.w.orch.start({ keyref: BOX_REF, origin: 'approval' });
  await b.w.orch.idle();
  return run.runId;
}

const runOf = (b: World, runId: string) => {
  const run = b.w.store.run(runId);
  assert.ok(run !== undefined);
  return run;
};

const stepFailures = (b: World, code: string): number =>
  b.w.parts.audit.read(0).entries.filter((e) => e.action === 'rotation.step_failed' && e.detail['code'] === code).length;
const auditCount = (b: World, action: string): number => b.w.parts.audit.read(0).entries.filter((e) => e.action === action).length;

/** A run that has been through publish, lead and proof: N' taken by Google after two refused proofs, now in grace with N. Returns its id. */
async function promoted(b: World): Promise<string> {
  await b.ownerUploads();
  const runId = await rotate(b);
  await b.pass(LEAD);
  await b.pass(MINUTE);
  b.google.takeUpload();
  await b.pass(2 * MINUTE);
  assert.equal(runOf(b, runId).state, 'grace');
  return runId;
}

test('KBOX-55 after issuing the fake holds an upload of exactly N and N\', made before any proof, and the served JWKS lists pending and current', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  const old = await b.kidOf(1);
  const runId = await rotate(b);
  const fresh = await b.kidOf(2);
  assert.equal(runOf(b, runId).state, 'checking');
  assert.equal(b.patches().length, 1);
  assert.deepEqual(b.uploaded(), [old, fresh], 'N and N\', in generation order');
  assert.deepEqual(b.google.stsKids(), [old], 'one exchange, signed with the current generation: no proof of N\' was asked yet');
  assert.deepEqual((await b.jwks()).keys.map((k) => k.kid), [fresh, old], 'the served JWKS lists the pending and the current generation');
  assert.deepEqual(b.masterAsked, []);
});

test('KBOX-55 a crash at stored makes exactly one PATCH after reconcile; the run reaches checking with one pending generation', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  b.w.checkpoints.arm('stored');
  const runId = await rotate(b);
  assert.equal(b.patches().length, 0, 'the process died before any publish');
  b.w.checkpoints.crashAt = undefined;
  b.w.build();
  await b.w.reconciler.run();
  await b.w.orch.idle();
  assert.equal(b.patches().length, 1);
  assert.equal(runOf(b, runId).state, 'checking');
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'current' }, { gen: 2, status: 'pending' }]);
});

test('KBOX-55 a crash at published repeats the PATCH with a byte-identical body; the run reaches checking with one pending generation', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  b.w.checkpoints.arm('published');
  const runId = await rotate(b);
  assert.equal(b.patches().length, 1);
  assert.equal(runOf(b, runId).state, 'issuing');
  b.w.checkpoints.crashAt = undefined;
  b.w.build();
  await b.w.reconciler.run();
  await b.w.orch.idle();
  const [first, second] = b.patches();
  assert.equal(b.patches().length, 2, 'every pass of issuing publishes');
  assert.equal(second?.body, first?.body, 'the same set, byte for byte');
  assert.equal(runOf(b, runId).state, 'checking');
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'current' }, { gen: 2, status: 'pending' }]);
});

test('KBOX-55 KBOX-17 PATCH 503 twice then 200: two step_failed rows, retries 1 then 2 minutes apart, the lead counted from the third PATCH, and the first proof retry a minute after the first proof refusal', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  b.google.override('provider-patch', UNAVAILABLE);
  const runId = await rotate(b);
  assert.equal(b.patches().length, 1);
  await b.pass(MINUTE);
  assert.equal(b.patches().length, 2, 'the first retry, a minute later');
  b.google.override('provider-patch', undefined);
  await b.pass(MINUTE);
  assert.equal(b.patches().length, 2, 'the second retry waits 2 minutes, not 1');
  await b.pass(MINUTE);
  assert.equal(b.patches().length, 3);
  const thirdAt = b.w.clock.now();
  assert.equal(stepFailures(b, 'publish_unreachable'), 2);
  assert.equal(runOf(b, runId).state, 'checking');
  assert.equal(runOf(b, runId).waitUntil, thirdAt + LEAD, 'the lead starts after the publish that took');
  assert.equal(runOf(b, runId).attempts, 0, 'the publish retries do not count against the proof');
  const fresh = await b.kidOf(2);
  await b.pass(LEAD - MINUTE);
  assert.equal(b.stsWith(fresh), 0, 'no proof before the lead');
  await b.pass(MINUTE);
  assert.equal(b.stsWith(fresh), 1, 'the first proof, refused: Google holds no upload yet');
  await b.pass(MINUTE);
  assert.equal(b.stsWith(fresh), 2, 'its first retry a minute later, the backoff restarted at its first rung');
});

test('KBOX-55 STS answering 429 to the publish exchange is retried and N keeps its proof; only a refusal of the token itself is untrusted', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  const provedAt = b.w.clock.now();
  b.w.store.markProved(BOX_REF, 1, provedAt);
  b.google.override('sts', { kind: 'status', status: 429, body: '{}' });
  const runId = await rotate(b);
  await b.pass(MINUTE);
  assert.equal(runOf(b, runId).state, 'issuing');
  assert.equal(stepFailures(b, 'publish_unreachable'), 2);
  assert.equal(b.w.store.gen(BOX_REF, 1)?.provedAt, provedAt, 'a rate limit says nothing about the key');
  b.google.override('sts', undefined);
  await b.pass(2 * MINUTE);
  assert.equal(runOf(b, runId).state, 'checking');
});

test('KBOX-55 STS answering 429 throughout fails the run publish_unreachable at opened_at + lead/2, and N keeps its proof (a 429 is never untrusted)', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  const provedAt = b.w.clock.now();
  b.w.store.markProved(BOX_REF, 1, provedAt);
  b.google.override('sts', { kind: 'status', status: 429, body: '{}' });
  const runId = await rotate(b);
  await b.pass(LEAD / 2);
  const run = runOf(b, runId);
  assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'issuing', 'publish_unreachable']);
  assert.equal(b.w.store.gen(BOX_REF, 1)?.provedAt, provedAt, 'a rate limit says nothing about the key');
  assert.equal(stepFailures(b, 'publish_untrusted'), 0);
});

test('KBOX-55 PATCH 503 throughout fails the run publish_unreachable at opened_at + lead/2: N\' failed and its value deleted, N current and still proven, one notice, no master asked, no PATCH after', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  const provedAt = b.w.clock.now();
  b.w.store.markProved(BOX_REF, 1, provedAt);
  b.google.override('provider-patch', UNAVAILABLE);
  const runId = await rotate(b);
  await b.pass(LEAD / 2 - MINUTE);
  assert.equal(runOf(b, runId).state, 'issuing', 'still retrying a minute before the deadline');
  await b.pass(MINUTE);
  const run = runOf(b, runId);
  assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'issuing', 'publish_unreachable']);
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'current' }, { gen: 2, status: 'failed' }]);
  assert.equal(await b.valueOf(2), undefined);
  assert.notEqual(await b.valueOf(1), undefined);
  assert.equal(b.w.store.gen(BOX_REF, 1)?.provedAt, provedAt, 'N is still proven: the exchange of every publish was accepted');
  assert.equal(b.w.events('rotation.failed').length, 1);
  assert.equal(b.w.push.sent.filter((m) => m.kind === 'rotation_failed').length, 1);
  const patches = b.patches().length;
  await b.pass(2 * HOUR);
  assert.equal(b.patches().length, patches, 'no PATCH follows');
  assert.deepEqual(b.masterAsked, []);
});

test('KBOX-55 PATCH 403 throughout fails the run publish_refused in the same way, N still proven', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  const provedAt = b.w.clock.now();
  b.w.store.markProved(BOX_REF, 1, provedAt);
  b.google.override('provider-patch', { kind: 'status', status: 403, body: '{"error":{"code":403}}' });
  const runId = await rotate(b);
  await b.pass(LEAD / 2);
  const run = runOf(b, runId);
  assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'issuing', 'publish_refused']);
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'current' }, { gen: 2, status: 'failed' }]);
  assert.equal(b.w.store.gen(BOX_REF, 1)?.provedAt, provedAt);
  assert.equal(b.w.events('rotation.failed').length, 1);
});

test('KBOX-55 STS refusing N throughout fails the run publish_untrusted: N is current and no longer proven (so the box stops asking for a rotation each day), N\' failed', async (t) => {
  const b = await world(t);
  b.w.store.markProved(BOX_REF, 1, b.w.clock.now());
  b.google.override('sts', { kind: 'status', status: 400, body: '{"error":"invalid_grant"}' });
  const runId = await rotate(b);
  await b.pass(LEAD / 2);
  const run = runOf(b, runId);
  assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'issuing', 'publish_untrusted']);
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'current' }, { gen: 2, status: 'failed' }]);
  assert.equal(b.w.store.gen(BOX_REF, 1)?.provedAt, null, 'clearProved, as jwks_not_taken does; the effect on the daily tick is KBOX-55 "Due only once proven" (key-routes.test.ts)');
  assert.equal(b.patches().length, 0);
});

// --- configuration no retry can fix: the run fails at once, with no Google call ---------------------------------------------------------

for (const [name, options, code] of [
  ['a malformed audience', { identity: { ...IDENTITY, audience: AUDIENCE.replace('//iam', 'https://iam') } }, 'audience_form'],
  ['a missing project', { identity: { issuer: IDENTITY.issuer, audience: AUDIENCE } }, 'publish_unconfigured'],
  ['a box key kit without a publisher', { omitPublisher: true }, 'publish_unconfigured'],
  ['no identity client', { omitIdentityHttp: true }, 'publish_unconfigured'],
] as const satisfies readonly (readonly [string, Options, string])[]) {
  test(`KBOX-55 ${name} fails the run at once, ${code}, with zero Google calls and N current`, async (t) => {
    const b = await world(t, options);
    const runId = await rotate(b);
    const run = runOf(b, runId);
    assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'issuing', code]);
    assert.equal(b.google.requests.length, 0);
    assert.deepEqual(b.gens(), [{ gen: 1, status: 'current' }, { gen: 2, status: 'failed' }]);
    assert.equal(b.w.events('rotation.failed').length, 1);
  });
}

test('KBOX-55 with no federation the run fails identity_unconfigured in issuing after the store, with no Google call and N\' failed', async (t) => {
  const b = await world(t, { federation: false });
  const runId = await rotate(b);
  const run = runOf(b, runId);
  assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'issuing', 'identity_unconfigured']);
  assert.equal(b.google.requests.length, 0);
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'current' }, { gen: 2, status: 'failed' }]);
});

test('KBOX-55 N\'s value gone from the vault before issuing publishes: the run fails publish_failed with zero Google calls', async (t) => {
  const b = await world(t);
  b.w.checkpoints.hook = (point) => {
    if (point === 'stored') b.w.parts.vault.retire(BOX_REF, 1);
    return Promise.resolve();
  };
  const runId = await rotate(b);
  const run = runOf(b, runId);
  assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'issuing', 'publish_failed']);
  assert.equal(b.google.requests.length, 0);
});

test('KBOX-55 N\' cannot be lent at stored while N can: the run fails publish_failed with zero Google calls (never a shorter upload)', async (t) => {
  const b = await world(t);
  b.w.checkpoints.hook = (point) => {
    if (point === 'stored') b.w.parts.vault.retire(BOX_REF, 2);
    return Promise.resolve();
  };
  const runId = await rotate(b);
  const run = runOf(b, runId);
  assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'issuing', 'publish_failed']);
  assert.equal(b.google.requests.length, 0);
  assert.notEqual(await b.valueOf(1), undefined);
});

// --- revoking ----------------------------------------------------------------------------------------------------------------------------

test('KBOX-55 revoking after two refused proofs: after grace one PATCH with N\' only, sent after N\'s value is gone, signed with N\'; the run completes on the answer ok', async (t) => {
  const b = await world(t);
  const old = await b.kidOf(1);
  const runId = await promoted(b);
  const fresh = await b.kidOf(2);
  assert.equal(b.patches().length, 1, 'only the issuing publish so far');
  assert.deepEqual((await b.jwks()).keys.map((k) => k.kid), [fresh, old], 'grace keeps N listed');
  assert.deepEqual(b.uploaded(), [old, fresh], 'and uploaded');
  const seen: { patches?: number; value?: string | undefined } = {};
  b.w.checkpoints.hook = async (point) => {
    if (point === 'old_retired') Object.assign(seen, { patches: b.patches().length, value: await b.valueOf(1) });
  };
  await b.pass(GRACE);
  assert.deepEqual(seen, { patches: 1, value: undefined }, 'N\'s value was gone before the retire PATCH');
  assert.equal(b.patches().length, 2);
  assert.deepEqual(b.uploaded(), [fresh], 'N\' only');
  assert.equal(b.google.stsKids().at(-1), fresh, 'the retire exchange is signed with the current generation, N\'');
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'retired' }, { gen: 2, status: 'current' }]);
  assert.equal(runOf(b, runId).state, 'done');
  assert.equal(auditCount(b, 'rotation.completed'), 1);
  assert.deepEqual(b.masterAsked, []);
});

test('KBOX-55 KBOX-17 a retire PATCH answered 503: N retired and its value gone, the run stays in revoking with one revoke_unconfirmed (attempt 1), one old_key_still_on and one key.revoked; the retries come 1 then 2 minutes later; a later 200 completes the run', async (t) => {
  const b = await world(t);
  const runId = await promoted(b);
  b.google.override('provider-patch', UNAVAILABLE);
  await b.pass(GRACE);
  assert.equal(b.patches().length, 2, 'the first retire PATCH');
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'retired' }, { gen: 2, status: 'current' }]);
  assert.equal(await b.valueOf(1), undefined);
  assert.equal(runOf(b, runId).state, 'revoking');
  const unconfirmed = b.w.parts.audit.read(0).entries.filter((e) => e.action === 'rotation.revoke_unconfirmed');
  assert.deepEqual(unconfirmed.map((e) => e.detail['attempt']), [1], 'the once-per-run row is written although the proof retried in checking');
  assert.equal(b.w.events('rotation.old_key_still_on').length, 1);
  await b.pass(MINUTE);
  assert.equal(b.patches().length, 3, 'the retry comes a minute later');
  await b.pass(MINUTE);
  assert.equal(b.patches().length, 3, 'the next waits two minutes');
  await b.pass(MINUTE);
  assert.equal(b.patches().length, 4);
  assert.equal(auditCount(b, 'rotation.revoke_unconfirmed'), 1, 'one row per run');
  assert.equal(b.w.events('rotation.old_key_still_on').length, 1);
  assert.equal(auditCount(b, 'key.revoked'), 1);
  b.google.override('provider-patch', undefined);
  await b.pass(4 * MINUTE);
  assert.equal(b.patches().length, 5);
  assert.equal(runOf(b, runId).state, 'done');
  assert.equal(auditCount(b, 'key.revoked'), 1);
  assert.equal(auditCount(b, 'rotation.completed'), 1);
});

test('KBOX-55 KBOX-17 a throw in the retire publish goes to retryRevoke and records its cause once: two failing passes give one revoke_unconfirmed, one old_key_still_on, one step_failed for revoking (publish_failed)', async (t) => {
  const b = await world(t);
  const runId = await promoted(b);
  b.w.checkpoints.hook = (point) => {
    // N' cannot be lent from here on: the retire upload throws on every pass.
    if (point === 'old_retired') b.w.parts.vault.retire(BOX_REF, 2);
    return Promise.resolve();
  };
  await b.pass(GRACE);
  assert.equal(runOf(b, runId).state, 'revoking');
  await b.pass(MINUTE);
  await b.pass(2 * MINUTE);
  assert.equal(b.patches().length, 1, 'no retire PATCH: the throw came before any call');
  assert.equal(runOf(b, runId).state, 'revoking');
  assert.equal(auditCount(b, 'rotation.revoke_unconfirmed'), 1);
  assert.equal(b.w.events('rotation.old_key_still_on').length, 1);
  const revokingFailures = b.w.parts.audit.read(0).entries.filter((e) => e.action === 'rotation.step_failed' && e.detail['step'] === 'revoking');
  assert.equal(revokingFailures.length, 1);
  assert.equal(revokingFailures[0]?.detail['code'], 'publish_failed');
});

test('KBOX-55 a crash at old_retired: after reconcile one PATCH with N\' only, N\'s value stays gone, one key.revoked in all, and the run completes', async (t) => {
  const b = await world(t);
  const runId = await promoted(b);
  const fresh = await b.kidOf(2);
  b.w.checkpoints.arm('old_retired');
  await b.pass(GRACE);
  assert.equal(runOf(b, runId).state, 'revoking');
  assert.equal(b.patches().length, 1, 'the process died before the retire PATCH');
  assert.equal(await b.valueOf(1), undefined);
  b.w.checkpoints.crashAt = undefined;
  b.w.build();
  await b.w.orch.resume();
  assert.equal(b.patches().length, 2);
  assert.deepEqual(b.uploaded(), [fresh]);
  assert.equal(await b.valueOf(1), undefined);
  assert.equal(auditCount(b, 'key.revoked'), 1);
  assert.equal(runOf(b, runId).state, 'done');
});

// --- rollback and the next run ------------------------------------------------------------------------------------------------------------

test('KBOX-55 a run that fails jwks_not_taken after a successful publish makes no call during rollback; the next run uploads N\'\' and N only', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  const old = await b.kidOf(1);
  const runId = await rotate(b);
  const second = await b.kidOf(2);
  await b.pass(2 * LEAD);
  const run = runOf(b, runId);
  assert.deepEqual([run.state, run.failedStep, run.reasonCode], ['failed', 'checking', 'jwks_not_taken']);
  assert.equal(b.patches().length, 1, 'the rollback made no call: no PATCH after the issuing publish');
  assert.deepEqual(b.gens(), [{ gen: 1, status: 'current' }, { gen: 2, status: 'failed' }]);
  await rotate(b);
  const third = await b.kidOf(3);
  assert.equal(b.patches().length, 2);
  assert.deepEqual(b.uploaded(), [old, third], 'N\'\' and N: the failed N\' leaves Google\'s list at this publish');
  assert.ok(!b.uploaded().includes(second));
});

// --- the mint marks the key proven; the store resets attempts per step ---------------------------------------------------------------------

test('KBOX-55 the wif mint in issuing marks the current generation proven; a mint STS refuses marks nothing', async (t) => {
  const b = await world(t);
  await b.ownerUploads();
  assert.equal(b.w.store.gen(BOX_REF, 1)?.provedAt, null);
  await rotate(b);
  assert.equal(b.w.store.gen(BOX_REF, 1)?.provedAt, b.w.clock.now(), 'proven by the exchange of the publish');
  const c = await world(t);
  c.google.override('sts', { kind: 'status', status: 400, body: '{}' });
  await rotate(c);
  assert.equal(c.w.store.gen(BOX_REF, 1)?.provedAt, null);
});

test('KBOX-17 the store writes attempts 0 when an update changes the state and names no attempts; a patch that keeps the state keeps the count, and one that names attempts writes it', async (t) => {
  const b = await world(t);
  const runId = await rotate(b);
  b.w.orch.stop();
  const attempts = (): number => runOf(b, runId).attempts;
  b.w.store.update(runId, { attempts: 3 });
  assert.equal(attempts(), 3);
  b.w.store.update(runId, { waitUntil: 5 });
  assert.equal(attempts(), 3, 'a patch that names no state keeps the count');
  b.w.store.update(runId, { state: runOf(b, runId).state });
  assert.equal(attempts(), 3, 'a patch that keeps the state keeps the count');
  b.w.store.update(runId, { state: 'promoting', waitUntil: 7 });
  assert.equal(attempts(), 0, 'a change of state starts the count again');
  b.w.store.update(runId, { state: 'grace', attempts: 2 });
  assert.equal(attempts(), 2, 'a patch that names attempts writes it');
});
