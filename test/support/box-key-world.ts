// The box's own Google signing key over the real google entry and the fake Google (uploads held): the world of test/box-key-publish.test.ts,
// reduced to what a run's retire needs. A second copy, kept apart so that file's own world is untouched.
import assert from 'node:assert/strict';
import type { TestContext } from 'node:test';
import type { BoxIdentity } from '../../src/ports/platform.ts';
import { createGoogleEntry } from '../../src/platforms/google/index.ts';
import { BOX_SUBJECT } from '../../src/platforms/google/oidc.ts';
import { ensureBoxKeys } from '../../src/shell/box-keys.ts';
import { identityRoutes } from '../../src/shell/identity-routes.ts';
import { createPlatformSource } from '../../src/shell/platform-source.ts';
import { fakeGoogle } from '../fakes/google.ts';
import type { FakeGoogle, TrustedJwk } from '../fakes/google.ts';
import { adapterHttpTo, seededRandom } from '../kit/index.ts';
import { rotationWorld } from './rotation-world.ts';
import type { RotationWorld } from './rotation-world.ts';

export const BOX_REF = 'google/p/OIDC_SIGNING_KEY';
export const WIF = 'p-wif01';
const AUDIENCE = '//iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/kbox-pool/providers/kbox-prov';
const IDENTITY: BoxIdentity = { issuer: 'https://keys.box.example', audience: AUDIENCE, wifProject: WIF };
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const LEAD = 24 * HOUR;
export const GRACE = HOUR;

export interface BoxKeyWorld {
  readonly w: RotationWorld;
  readonly google: FakeGoogle;
  pass(ms: number): Promise<void>;
  /** A run through publish, lead and proof: N' taken by Google, in grace with N. Returns its id. */
  promoted(): Promise<string>;
}

export async function boxKeyWorld(t: TestContext): Promise<BoxKeyWorld> {
  const google = await fakeGoogle(t, { audience: AUDIENCE, issuer: IDENTITY.issuer, subject: BOX_SUBJECT, uploads: 'hold' });
  const sink = { add: () => undefined };
  let real: ReturnType<typeof createPlatformSource> | undefined;
  const now = (): ReturnType<typeof createPlatformSource> => {
    assert.ok(real !== undefined, 'the source is read before the world is built');
    return real;
  };
  const w = await rotationWorld(t, {
    federation: { identity: IDENTITY, minted: sink },
    source: () => ({ platform: (id) => now().platform(id), destination: (kind) => now().destination(kind), master: (p, at, items) => now().master(p, at, items), masters: (p) => now().masters(p) }),
  });
  const entry = createGoogleEntry({
    http: adapterHttpTo(google),
    clock: w.clock,
    identity: IDENTITY,
    minted: sink,
    keyInfo: (keyref) => w.store.keyInfo(keyref),
    onExchanged: (keyref) => {
      const current = w.store.key(keyref)?.genCurrent;
      if (current !== undefined) w.store.markProved(keyref, current, w.clock.now());
    },
    identityHttp: adapterHttpTo(google),
  });
  real = createPlatformSource({ registry: [entry], meta: w.parts.meta, vault: w.parts.vault, keyInfo: (keyref) => w.store.keyInfo(keyref) });
  ensureBoxKeys({ registry: [entry], meta: w.parts.meta, vault: w.parts.vault, store: w.store, random: seededRandom(7), clock: w.clock, audit: w.parts.audit });
  w.build();
  const [, jwksRoute] = identityRoutes({ registry: [entry], source: real, meta: w.parts.meta, vault: w.parts.vault, generations: (keyref) => w.store.gens(keyref), issuer: IDENTITY.issuer });
  assert.ok(jwksRoute !== undefined);
  const pass = async (ms: number): Promise<void> => {
    const end = w.clock.now() + ms;
    while (w.clock.now() < end) {
      w.clock.advance(Math.min(MINUTE, end - w.clock.now()));
      await w.orch.idle();
    }
  };
  return {
    w,
    google,
    pass,
    async promoted() {
      const reply = await jwksRoute.run({ actor: 'box', source: { address: '203.0.113.9', network: '203.0.113.0/24' }, abort: new AbortController().signal, query: new URLSearchParams(), body: undefined, params: {}, cookie: undefined });
      assert.ok('json' in reply);
      google.ownerUploads((reply.json as { keys: TrustedJwk[] }).keys);
      const run = w.orch.start({ keyref: BOX_REF, origin: 'approval' });
      await w.orch.idle();
      await pass(LEAD);
      await pass(MINUTE);
      google.takeUpload();
      await pass(2 * MINUTE);
      assert.equal(w.store.run(run.runId)?.state, 'grace');
      return run.runId;
    },
  };
}
