// The box's own Google signing key over the real google entry and the fake Google (uploads held): the world of test/box-key-publish.test.ts,
// shared with test/revoke-code.test.ts.
import assert from 'node:assert/strict';
import { createECDH, createHash } from 'node:crypto';
import type { TestContext } from 'node:test';
import type { BoxIdentity, PlatformEntry, RegistryDeps } from '../../src/ports/platform.ts';
import { VaultError } from '../../src/pure/errors.ts';
import { createGoogleEntry } from '../../src/platforms/google/index.ts';
import { BOX_SUBJECT } from '../../src/platforms/google/oidc.ts';
import { ensureBoxKeys } from '../../src/shell/box-keys.ts';
import { identityRoutes } from '../../src/shell/identity-routes.ts';
import { createPlatformSource } from '../../src/shell/platform-source.ts';
import type { PlatformSource } from '../../src/shell/rotation-ports.ts';
import { fakeGoogle } from '../fakes/google.ts';
import type { FakeGoogle, GoogleRequest, TrustedJwk } from '../fakes/google.ts';
import { rotationWorld } from './rotation-world.ts';
import type { RotationWorld } from './rotation-world.ts';
import { adapterHttpTo, seededRandom } from '../kit/index.ts';

export const BOX_REF = 'google/p/OIDC_SIGNING_KEY';
export const AUDIENCE = '//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/kbox-pool/providers/kbox-prov';
export const WIF = 'p-wif01';
export const IDENTITY: BoxIdentity = { issuer: 'https://keys.box.example', audience: AUDIENCE, wifProject: WIF };
export const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;
/** KBOX-55 "The lead": JWKS_PUBLISH_LEAD_MS is 24 hours. */
export const LEAD = 24 * HOUR;
/** The box key's grace (KBOX-55 creation: `grace_hours` 1). */
export const GRACE = HOUR;

export interface PublicJwk extends TrustedJwk {
  readonly alg: 'ES256';
  readonly use: 'sig';
}

/** The public JWK of a scalar given as 43 base64url characters, computed here (RFC 7638 thumbprint as kid), independent of src. */
export function jwkOf(text: string): PublicJwk {
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from(text, 'base64url'));
  const point = ecdh.getPublicKey();
  const x = point.subarray(1, 33).toString('base64url');
  const y = point.subarray(33, 65).toString('base64url');
  const kid = createHash('sha256').update(`{"crv":"P-256","kty":"EC","x":"${x}","y":"${y}"}`).digest('base64url');
  return { kty: 'EC', crv: 'P-256', x, y, kid, alg: 'ES256', use: 'sig' };
}

export interface World {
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

export interface Options {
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
export async function world(t: TestContext, o: Options = {}): Promise<World> {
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
