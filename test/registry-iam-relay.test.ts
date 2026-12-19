// KBOX-13 (revision 9): no relay profile and no registry entry may name a core-only host (today iam.googleapis.com), which only the box key's
// publisher reaches (KBOX-47). The registry check refuses such a registry with `core_only_host`, naming the platform, before a process starts.
import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { test } from 'node:test';
import type { PlatformEntry } from '../src/ports/platform.ts';
import type { RelayProfile } from '../src/ports/relay-profile.ts';
import { checkRegistry, RegistryRefused } from '../src/pure/profile.ts';
import { googleRelayProfile } from '../src/platforms/google/relay.ts';
import { REGISTRY } from '../src/platforms/registry.ts';
import { startCore } from '../src/main-core.ts';
import { NO_ISSUER_CLASSIFY, NO_ISSUER_SHAPE, PROJECT_REGISTRY, STORAGE_HOST, hostProfile, pathProfile, projectProfile } from './fixtures/profiles.ts';
import { coreInputs } from './support/core-start.ts';

const IAM = 'iam.googleapis.com';

const withRelay = (id: string, relay: RelayProfile): PlatformEntry => ({ id, relay: { ...relay, platform: id }, shape: NO_ISSUER_SHAPE, classify: NO_ISSUER_CLASSIFY, unverified: [] });
const projectEntry = (relay: RelayProfile): PlatformEntry => {
  const base = PROJECT_REGISTRY.find((e) => e.id === 'projplat');
  assert.ok(base !== undefined);
  return { ...base, relay };
};

const hostsOfGoogle = googleRelayProfile.origin.kind === 'host-in-path' ? googleRelayProfile.origin.hosts : [];

/** Each registry with the core-only host named in one more way, and the platform the check must name. */
const NAMING: readonly (readonly [string, PlatformEntry])[] = [
  ["Google's profile with the host added to its origin hosts", withRelay('google', { ...googleRelayProfile, origin: { kind: 'host-in-path', hosts: [...hostsOfGoogle, IAM] } })],
  ['a profile with a fixed origin on the host', withRelay('fixedplat', { ...pathProfile, origin: { kind: 'fixed', host: IAM } })],
  ['a profile with an allow rule for the host (not bad_host)', withRelay('allowplat', { ...hostProfile, allow: [...hostProfile.allow, { id: 'iam-get', method: 'GET', host: IAM, pathTemplate: '/v1/x', query: {} }] })],
  ['a project-host profile whose domain is googleapis.com, one label (iam) under it', projectEntry({ ...projectProfile, origin: { kind: 'project-host', domain: 'googleapis.com', refLength: 3 } })],
  ['an entry whose hosts hold the host', { id: 'hostsplat', shape: NO_ISSUER_SHAPE, classify: NO_ISSUER_CLASSIFY, hosts: ['api.example.com', IAM], unverified: [] }],
];

test('KBOX-13 positive control: the real registry passes the registry check, with no profile or host naming iam.googleapis.com', () => {
  assert.deepEqual(checkRegistry(REGISTRY), { ok: true });
});

for (const [name, entry] of NAMING) {
  test(`KBOX-13 KBOX-47 ${name} fails the registry check as core_only_host, naming its platform`, () => {
    assert.deepEqual(checkRegistry([entry]), { ok: false, code: 'core_only_host', platform: entry.id });
  });
}

test('KBOX-13 controls: the same shapes on a host that is not core-only pass, so core_only_host is the host and not the shape', () => {
  const passing: readonly PlatformEntry[] = [
    withRelay('google', { ...googleRelayProfile, origin: { kind: 'host-in-path', hosts: [...hostsOfGoogle, 'monitoring.googleapis.com'] } }),
    withRelay('allowplat', { ...hostProfile, allow: [...hostProfile.allow, { id: 'objects-get', method: 'GET', host: STORAGE_HOST, pathTemplate: '/v1/x', query: {} }] }),
    { id: 'hostsplat', shape: NO_ISSUER_SHAPE, classify: NO_ISSUER_CLASSIFY, hosts: ['api.example.com', 'sts.googleapis.com'], unverified: [] },
  ];
  for (const entry of passing) assert.deepEqual(checkRegistry([entry]), { ok: true }, entry.id);
});

test('KBOX-13 the core-only check runs before the profile compiles: an allow rule for the host is core_only_host and not bad_host', () => {
  const [, allow] = NAMING[2] ?? [];
  assert.ok(allow !== undefined);
  assert.equal(checkRegistry([allow]).ok, false);
  assert.notDeepEqual(checkRegistry([allow]), { ok: false, code: 'bad_host', platform: allow.id });
});

// --- startup -----------------------------------------------------------------------------------------------------------------------

for (const [name, entry] of NAMING) {
  test(`KBOX-13 core refuses to start over a registry with ${name}: RegistryRefused core_only_host before it listens`, async (t) => {
    const { env, runtime, socket } = await coreInputs(t);
    await assert.rejects(
      startCore(env, { ...runtime, registry: [entry] }),
      (error: unknown) => error instanceof RegistryRefused && error.code === 'core_only_host' && error.platform === entry.id,
    );
    assert.equal(existsSync(socket), false, 'nothing listened');
  });
}
