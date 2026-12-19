// KBOX-55, KBOX-41, KBOX-47 (revision 9): the box key's JWKS upload, `publishJwks`, over the fake Google. One STS exchange signed with the signer,
// one `generateAccessToken` for `kbox-wif` with the IAM scope, one PATCH of the provider's `oidc.jwksJson` on the identity client. Every answer
// of the three calls is one verdict (ok, refused, untrusted, unreachable) and a configuration the call cannot run with answers before any
// call. Also: `kitFor` lends the publisher to the box key's kit only, `kbox-wif` is reserved, and `KB_OIDC_PROJECT` is read at start.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { AdapterHttp } from '../src/ports/http.ts';
import type { BoxIdentity, PublishVerdict, RegistryDeps } from '../src/ports/platform.ts';
import type { Lent } from '../src/ports/types.ts';
import { startCore } from '../src/main-core.ts';
import { createGoogleEntry } from '../src/platforms/google/index.ts';
import { publishJwks } from '../src/platforms/google/jwks-publish.ts';
import { createMinter } from '../src/platforms/google/minter.ts';
import { targetOf } from '../src/platforms/google/scope.ts';
import { createRegistry } from '../src/platforms/registry.ts';
import { kitFor } from '../src/shell/rotation-ports.ts';
import { sourceOf } from './fakes/platform-entry.ts';
import { lent } from './kit/index.ts';
import { coreInputs } from './support/core-start.ts';
import { IDENTITY, P1, WIF_PROJECT, googleWorld, testKey, wifAccountOf } from './support/google-world.ts';
import type { GoogleWorld } from './support/google-world.ts';

const IAM_SCOPE = 'https://www.googleapis.com/auth/iam';
const PROVIDER_PATH = '/v1/projects/123456789012/locations/global/workloadIdentityPools/kbox-pool/providers/kbox-oidc';
const UPDATE = `${PROVIDER_PATH}?updateMask=oidc.jwksJson`;
const N = testKey('1');
const N2 = testKey('2');
const BOX_REF = 'google/p/OIDC_SIGNING_KEY';

interface Minted {
  readonly holder: string;
  readonly value: string;
}

interface Rig {
  readonly w: GoogleWorld;
  readonly deps: RegistryDeps;
  readonly minted: Minted[];
  /** The upload of N and N', signed with N, unless told otherwise. */
  publish(keys?: readonly Lent[], signer?: Lent): Promise<PublishVerdict>;
  /** How many requests the fake saw, whichever client sent them. */
  calls(): number;
}

interface RigOptions {
  /** Deps that replace the full set, given the world they run against. */
  readonly over?: (w: GoogleWorld) => Partial<RegistryDeps>;
  /** A part core hands the entry that this rig leaves out. */
  readonly omit?: 'identity' | 'identityHttp' | 'minted' | 'keyInfo';
}

async function rig(t: TestContext, options: RigOptions = {}): Promise<Rig> {
  const w = await googleWorld(t, [P1]);
  const minted: Minted[] = [];
  const { omit } = options;
  const deps: RegistryDeps = {
    http: w.http,
    clock: w.clock,
    ...(omit === 'identityHttp' ? {} : { identityHttp: w.identityHttp }),
    ...(omit === 'identity' ? {} : { identity: { ...IDENTITY, wifProject: WIF_PROJECT } }),
    ...(omit === 'minted' ? {} : { minted: { add: (holder: string, value: Uint8Array) => void minted.push({ holder, value: Buffer.from(value).toString('utf8') }) } }),
    ...(omit === 'keyInfo' ? {} : { keyInfo: () => undefined }),
    ...options.over?.(w),
  };
  const minter = createMinter(deps);
  return {
    w,
    deps,
    minted,
    publish: (keys = [w.master, N2.lent], signer = w.master) => publishJwks(deps, minter, keys, signer),
    calls: () => w.fake.requests.length,
  };
}

const jsonOf = (text: string): Record<string, unknown> => JSON.parse(text) as Record<string, unknown>;
const answer = (status: number, body = '{}') => ({ kind: 'status', status, body }) as const;

test('KBOX-55 publishing N and N\' makes exactly three calls in order: STS signed with the signer, generateAccessToken for kbox-wif with only the iam scope, one PATCH carrying the minted token', async (t) => {
  const r = await rig(t);
  assert.equal(await r.publish(), 'ok');
  const seen = r.w.fake.requests;
  assert.deepEqual(
    seen.map((s) => `${s.method} ${s.path.split('?')[0]}`),
    ['POST /v1/token', `POST /v1/projects/-/serviceAccounts/${wifAccountOf(WIF_PROJECT)}:generateAccessToken`, `PATCH ${PROVIDER_PATH}`],
  );
  assert.deepEqual(r.w.fake.stsKids(), [N.jwk.kid], 'the exchange is signed with the signer');
  assert.deepEqual(r.w.minted(), [wifAccountOf(WIF_PROJECT)]);
  assert.deepEqual(jsonOf(seen[1]?.body ?? '')['scope'], [IAM_SCOPE], 'exactly the iam scope');
  const patch = seen[2];
  assert.equal(patch?.path, UPDATE);
  assert.equal(patch?.contentType, 'application/json');
  const token = r.minted[1]?.value;
  assert.ok(token !== undefined);
  assert.equal(patch?.authorization, `Bearer ${token}`, 'the PATCH carries the token generateAccessToken minted');
});

test('KBOX-55 the PATCH body names oidc.jwksJson as JSON text holding the public keys of N and N\' and no private member anywhere', async (t) => {
  const r = await rig(t);
  await r.publish();
  const patch = r.w.fake.requests[2];
  assert.ok(patch !== undefined);
  const body = jsonOf(patch.body);
  assert.deepEqual(Object.keys(body), ['oidc']);
  const oidc = body['oidc'] as Record<string, unknown>;
  assert.deepEqual(Object.keys(oidc), ['jwksJson']);
  assert.equal(typeof oidc['jwksJson'], 'string', 'the field is JSON text, not an object');
  assert.deepEqual(jsonOf(String(oidc['jwksJson'])), { keys: [{ ...N.jwk, alg: 'ES256', use: 'sig' }, { ...N2.jwk, alg: 'ES256', use: 'sig' }] });
  assert.doesNotMatch(patch.body, /\\?"d\\?"\s*:/, "no private scalar in the body");
  assert.deepEqual(r.w.fake.lastUpload?.map((k) => k['kid']), [N.jwk.kid, N2.jwk.kid], 'the fake took it as an upload of both');
});

test('KBOX-47 STS and IAM Credentials go through the adapters\' client and the PATCH through the identity client alone; both tokens reach the minted sink under the account\'s address', async (t) => {
  const r = await rig(t);
  await r.publish();
  assert.deepEqual(r.w.http.sent.map((s) => s.originalHost), ['sts.googleapis.com', 'iamcredentials.googleapis.com']);
  assert.deepEqual(r.w.identityHttp.sent.map((s) => `${s.method} ${s.originalHost}`), ['PATCH iam.googleapis.com']);
  assert.deepEqual(
    r.minted.map((m) => m.holder),
    [wifAccountOf(WIF_PROJECT), wifAccountOf(WIF_PROJECT)],
  );
  assert.equal(r.minted.length, 2, 'the federated token and the minted token');
});

// --- configuration the call cannot run with: answered before any call ---------------------------------------------------------------

for (const [name, audience] of [
  ['an https: form', IDENTITY.audience.replace('//iam', 'https://iam')],
  ['letters in the project number', IDENTITY.audience.replace('123456789012', '12345abc')],
] as const) {
  test(`KBOX-55 an audience in ${name} is audience_form, with no call at all`, async (t) => {
    const r = await rig(t, { over: () => ({ identity: { ...IDENTITY, audience, wifProject: WIF_PROJECT } }) });
    assert.equal(await r.publish(), 'audience_form');
    assert.deepEqual([r.calls(), r.w.http.sent.length, r.w.identityHttp.sent.length], [0, 0, 0]);
  });
}

for (const [name, options] of [
  ['no wifProject', { over: () => ({ identity: IDENTITY }) }],
  ['no identity at all', { omit: 'identity' }],
  ['no identity client (as REGISTRY is built)', { omit: 'identityHttp' }],
  ['no minted sink', { omit: 'minted' }],
  ['no stored-record reader', { omit: 'keyInfo' }],
] as const satisfies readonly (readonly [string, RigOptions])[]) {
  test(`KBOX-55 ${name} is publish_unconfigured, with no call at all`, async (t) => {
    const r = await rig(t, options);
    assert.equal(await r.publish(), 'publish_unconfigured');
    assert.deepEqual([r.calls(), r.w.http.sent.length, r.w.identityHttp.sent.length], [0, 0, 0]);
  });
}

test('KBOX-55 a wifProject that is no project id never builds an address: publish_unconfigured, no call', async (t) => {
  const r = await rig(t, { over: () => ({ identity: { ...IDENTITY, wifProject: 'Not A Project' } }) });
  assert.equal(await r.publish(), 'publish_unconfigured');
  assert.equal(r.calls(), 0);
});

test('KBOX-55 a key that cannot be opened is thrown, not answered, and no call was made', async (t) => {
  const r = await rig(t);
  await assert.rejects(r.publish([lent(Buffer.from('not a key'), 'broken'), N2.lent]));
  assert.equal(r.calls(), 0);
});

// --- the answers of the three calls ---------------------------------------------------------------------------------------------------

const noPatch = (r: Rig): void => assert.equal(r.w.fake.requests.some((s) => s.method === 'PATCH'), false, 'no PATCH was made');

for (const [status, verdict] of [
  [400, 'untrusted'],
  [401, 'untrusted'],
  [403, 'untrusted'],
  [404, 'untrusted'],
  [408, 'unreachable'],
  [429, 'unreachable'],
  [500, 'unreachable'],
  [503, 'unreachable'],
] as const) {
  test(`KBOX-55 STS answering ${status} to the exchange is ${verdict}, and no PATCH follows`, async (t) => {
    const r = await rig(t);
    r.w.fake.override('sts', answer(status, '{"error":"invalid_grant"}'));
    assert.equal(await r.publish(), verdict);
    noPatch(r);
    assert.equal(r.w.fake.requests.length, 1, 'nothing after the exchange');
  });
}

test('KBOX-55 STS cut, or answering a 200 without a token, is unreachable', async (t) => {
  for (const override of [{ kind: 'cut' } as const, answer(200, '{"nothing":true}'), answer(200, 'text')]) {
    const r = await rig(t);
    r.w.fake.override('sts', override);
    assert.equal(await r.publish(), 'unreachable');
    noPatch(r);
  }
});

for (const [status, verdict] of [
  [400, 'refused'],
  [403, 'refused'],
  [429, 'refused'],
  [500, 'unreachable'],
  [503, 'unreachable'],
] as const) {
  test(`KBOX-55 generateAccessToken answering ${status} is ${verdict}, and no PATCH follows`, async (t) => {
    const r = await rig(t);
    r.w.fake.override('impersonate', answer(status));
    assert.equal(await r.publish(), verdict);
    noPatch(r);
  });
}

for (const [status, verdict] of [
  [400, 'refused'],
  [403, 'refused'],
  [409, 'refused'],
  [429, 'refused'],
  [500, 'unreachable'],
  [503, 'unreachable'],
] as const) {
  test(`KBOX-55 the PATCH answered ${status} is ${verdict}`, async (t) => {
    const r = await rig(t);
    r.w.fake.override('provider-patch', answer(status, '{"error":{"code":1}}'));
    assert.equal(await r.publish(), verdict);
  });
}

test('KBOX-55 the PATCH cut, or never answered, is unreachable', async (t) => {
  const r = await rig(t);
  r.w.fake.override('provider-patch', { kind: 'cut' });
  assert.equal(await r.publish(), 'unreachable');
  // The adapters' client has the 30 s deadline; this one is cut short so the hang is answered in the test's time.
  const quick = (w: GoogleWorld): AdapterHttp => ({ request: (req) => w.identityHttp.request({ ...req, timeoutMs: 100 }) });
  const hung = await rig(t, { over: (w) => ({ identityHttp: quick(w) }) });
  hung.w.fake.override('provider-patch', { kind: 'hang' });
  assert.equal(await hung.publish(), 'unreachable');
});

test('KBOX-55 a 200 with a text body is unreachable; a 200 with an error member is refused; a 200 object without one is ok', async (t) => {
  const r = await rig(t);
  r.w.fake.override('provider-patch', answer(200, 'done'));
  assert.equal(await r.publish(), 'unreachable');
  r.w.fake.override('provider-patch', answer(200, '{"done":true,"error":{}}'));
  assert.equal(await r.publish(), 'refused');
  r.w.fake.override('provider-patch', answer(200, '{}'));
  assert.equal(await r.publish(), 'ok', 'the Operation is not polled: any object without error is taken');
});

test('KBOX-55 the owner\'s first upload is what makes N\'s exchange work: with nothing trusting N the publish is untrusted', async (t) => {
  const r = await rig(t);
  r.w.fake.trust([]);
  assert.equal(await r.publish(), 'untrusted');
  r.w.fake.ownerUploads([N.jwk]);
  assert.equal(await r.publish(), 'ok');
});

// --- the box key's kit, the reserved account, and the start ----------------------------------------------------------------------------

test('KBOX-55 kitFor gives boxKeyPublisher to the box key\'s kit and to no other key\'s; the box key\'s kit is the positive control (same entry)', async (t) => {
  const r = await rig(t);
  const entry = createGoogleEntry(r.deps);
  assert.ok(entry.boxKeyPublisher !== undefined, 'the entry builds one');
  const source = sourceOf([entry]);
  assert.equal(kitFor(source, { platform: 'google', keyref: BOX_REF })?.boxKeyPublisher, entry.boxKeyPublisher);
  for (const keyref of ['google/shop/OIDC_SIGNING_KEY', 'google/p/MAPS_KEY']) assert.equal(kitFor(source, { platform: 'google', keyref })?.boxKeyPublisher, undefined, keyref);
  assert.equal(source.platform('google')?.boxKeyPublisher, entry.boxKeyPublisher, 'the platform view carries it for kitFor to strip');
});

test('KBOX-55 the entry\'s publisher is the same call: through the port it uploads N and N\'', async (t) => {
  const r = await rig(t);
  const entry = createGoogleEntry(r.deps);
  assert.equal(await entry.boxKeyPublisher?.publish([r.w.master, N2.lent], r.w.master), 'ok');
  assert.equal(r.w.fake.lastUpload?.length, 2);
});

test('KBOX-41 kbox-wif is reserved like kbox-keys: a key may not target it; another account of the same project passes', () => {
  assert.deepEqual(targetOf([`sa:${WIF_PROJECT}/kbox-wif`]), { ok: false, code: 'target_reserved' });
  assert.deepEqual(targetOf([`sa:${WIF_PROJECT}/kbox-keys`]), { ok: false, code: 'target_reserved' });
  assert.deepEqual(targetOf([`sa:${WIF_PROJECT}/kbox-other`]), { ok: true, target: { email: `kbox-other@${WIF_PROJECT}.iam.gserviceaccount.com`, project: WIF_PROJECT } });
});

const START_ENV = { KB_DOMAIN: 'box.example', KB_OIDC_AUDIENCE: IDENTITY.audience } as const;

async function startedWith(t: TestContext, env: Readonly<Record<string, string>>): Promise<RegistryDeps> {
  const { env: base, runtime } = await coreInputs(t);
  const kept: { deps?: RegistryDeps } = {};
  const core = await startCore({ ...base, ...env }, { ...runtime, registry: (deps) => ((kept.deps = deps), createRegistry(deps)) });
  t.after(() => core.stop());
  assert.ok(kept.deps !== undefined);
  return kept.deps;
}

for (const project of ['Not A Project', 'short', 'p-proj-', '1starts-with-digit', 'has space', 'x'.repeat(31)]) {
  test(`KBOX-55 with the audience set, KB_OIDC_PROJECT "${project}" stops the start before core listens`, async (t) => {
    const { env: base, runtime, socket } = await coreInputs(t);
    await assert.rejects(startCore({ ...base, ...START_ENV, KB_OIDC_PROJECT: project }, runtime), RangeError);
    assert.equal(existsSync(socket), false, 'nothing listened');
  });
}

test('KBOX-55 controls: the same malformed value with the audience unset starts; a well-formed value reaches BoxIdentity.wifProject; an absent one leaves it unset', async (t) => {
  await startedWith(t, { KB_DOMAIN: 'box.example', KB_OIDC_PROJECT: 'Not A Project' });
  const withProject = await startedWith(t, { ...START_ENV, KB_OIDC_PROJECT: WIF_PROJECT });
  assert.equal(withProject.identity?.wifProject, WIF_PROJECT);
  const without = await startedWith(t, START_ENV);
  assert.equal(without.identity?.audience, IDENTITY.audience);
  assert.equal(without.identity?.wifProject, undefined);
});
