// KBOX-47, KBOX-13 (revision 9): `identity` is a listed caller whose one host, iam.googleapis.com, is reachable by it alone. The gate serves
// `identity` exactly the hosts deploy/egress-hosts.json lists for it, and `relay` and `adapter` are refused the host because no relay profile
// and no registry entry names it. Judged over the real registry's hosts and the real host list, not a fixture's.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { CORE_ONLY_HOSTS, hostVerdict, parseEgressHosts } from '../src/pure/egress-policy.ts';
import type { Caller, EgressHost } from '../src/pure/egress-policy.ts';
import { projectOriginsOf } from '../src/pure/project-host.ts';
import { registryHostsOf } from '../src/pure/registry-entry.ts';
import { googleRelayProfile } from '../src/platforms/google/relay.ts';
import { REGISTRY } from '../src/platforms/registry.ts';
import { adapterHostsOf } from '../src/shell/relay-http.ts';
import { NO_ISSUER_CLASSIFY, NO_ISSUER_SHAPE, TEST_REGISTRY } from './fixtures/profiles.ts';
import { relayWorld } from './support/relay-world.ts';

const IAM = 'iam.googleapis.com';

const parsed = parseEgressHosts(JSON.parse(readFileSync(new URL('../deploy/egress-hosts.json', import.meta.url), 'utf8')) as unknown);
assert.ok(parsed.ok, 'deploy/egress-hosts.json parses');
const LISTED: readonly EgressHost[] = parsed.value;

const adapterHosts = adapterHostsOf(REGISTRY);
const registryHosts = registryHostsOf(REGISTRY);
const projectOrigins = projectOriginsOf(REGISTRY);
const verdict = (caller: Caller, host: string): string => hostVerdict(caller, host, adapterHosts, LISTED, registryHosts, projectOrigins);

test('KBOX-47 the box key publisher (caller identity) reaches iam.googleapis.com', () => {
  assert.equal(verdict('identity', IAM), 'allowed');
});

test('KBOX-47 KBOX-13 the relay and the adapters are refused iam.googleapis.com as the wrong caller, not as an undeclared host', () => {
  assert.equal(verdict('relay', IAM), 'wrong_caller');
  assert.equal(verdict('adapter', IAM), 'wrong_caller');
});

test('KBOX-47 caller identity reaches only its own listed hosts: another adapter host is the wrong caller and an unlisted host is undeclared', () => {
  assert.equal(verdict('identity', 'sts.googleapis.com'), 'wrong_caller');
  assert.equal(verdict('identity', 'iamcredentials.googleapis.com'), 'wrong_caller');
  assert.equal(verdict('identity', 'storage.googleapis.com'), 'wrong_caller');
  assert.equal(verdict('identity', 'fcm.googleapis.com'), 'wrong_caller', 'a push host is the push caller\'s');
  assert.equal(verdict('identity', 'unlisted.example.com'), 'undeclared_host');
});

test('KBOX-47 positive controls: the adapter still reaches sts.googleapis.com and the relay still reaches storage.googleapis.com', () => {
  assert.equal(verdict('adapter', 'sts.googleapis.com'), 'allowed');
  assert.equal(verdict('relay', 'storage.googleapis.com'), 'allowed');
});

test('KBOX-47 the host list names iam.googleapis.com for caller identity, and CORE_ONLY_HOSTS holds exactly the hosts the list names for it, each with a purpose', () => {
  const rows = LISTED.filter((e) => e.caller === 'identity');
  assert.deepEqual(rows.map((e) => e.host).sort(), [IAM], 'the spec: one row today');
  assert.deepEqual([...CORE_ONLY_HOSTS].sort(), rows.map((e) => e.host).sort());
  assert.ok(rows.every((e) => e.purpose.length > 0));
});

test('KBOX-13 KBOX-47 no relay profile, no entry host and no adapter host of the registry names iam.googleapis.com', () => {
  const origin = googleRelayProfile.origin;
  assert.equal(origin.kind, 'host-in-path');
  assert.ok(origin.kind === 'host-in-path' && !origin.hosts.includes(IAM));
  assert.ok(googleRelayProfile.allow.every((r) => r.host !== IAM));
  assert.equal(adapterHosts.includes(IAM), false);
  assert.equal(registryHosts.includes(IAM), false);
  assert.ok(REGISTRY.every((e) => !(e.hosts ?? []).includes(IAM)), 'no entry serves it to caller adapter');
});

test('KBOX-47 the host list parser takes caller identity and still refuses another caller word', () => {
  const row = { host: IAM, purpose: 'upload', caller: 'identity' };
  assert.deepEqual(parseEgressHosts({ hosts: [row] }), { ok: true, value: [row] });
  assert.deepEqual(parseEgressHosts({ hosts: [{ ...row, caller: 'core' }] }), { ok: false });
  assert.deepEqual(parseEgressHosts({ hosts: [{ ...row, caller: 'relay' }] }), { ok: false });
});

// --- the guard that held before this revision too: a relayed request for the host never reaches an upstream ------------------------

test('KBOX-13 a relayed request whose first path segment is iam.googleapis.com is refused and the upstream records nothing; an allowed storage request through the same relay reaches it', async (t) => {
  const registry = TEST_REGISTRY.map((e) => (e.id === 'hostplat' ? { id: 'hostplat', relay: { ...googleRelayProfile, platform: 'hostplat' }, shape: NO_ISSUER_SHAPE, classify: NO_ISSUER_CLASSIFY, unverified: [] } : e));
  const relay = await relayWorld(t, { registry });
  const refused = await relay.call(`/r/hostkey001/${IAM}/v1/projects/p/serviceAccounts/sa1/keys`, { method: 'POST' });
  assert.ok(refused.status === 400 || refused.status === 403, `status ${refused.status}`);
  assert.equal(relay.upstream.requests.length, 0, 'nothing reached the upstream');
  const allowed = await relay.call('/r/hostkey001/storage.googleapis.com/storage/v1/b/bucket-1/o');
  assert.equal(allowed.status, 200);
  assert.equal(relay.upstream.requests.length, 1, 'the control reached it');
});
