// KBOX-34 (revision 11) end to end: one OpenAI key that programs on a machine use. `POST /api/keys` with `mark_admin`, the owner's
// approval, a grant to the machine, and a relayed call with its relay pass. The real `openai` entry against the fake management API,
// which also stands as the upstream the relay calls; core's lend side and the relay on their own sockets.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { createOpenAiEntry } from '../../src/platforms/openai/index.ts';
import type { RegistryDeps } from '../../src/ports/platform.ts';
import { relayAddressOf } from '../../src/pure/target-parse.ts';
import { systemScheduler } from '../../src/shell/clock.ts';
import { isDeleting } from '../../src/shell/deletion-store.ts';
import { createEgress } from '../../src/shell/egress.ts';
import { createLendHandler, loadCredentialShapes } from '../../src/shell/lend-core.ts';
import { createLendClient, createLendServer } from '../../src/shell/lend-socket.ts';
import { createMintedValues } from '../../src/shell/minted-values.ts';
import { createPlatformSource } from '../../src/shell/platform-source.ts';
import { adapterHostsOf, createRelayServer } from '../../src/shell/relay-http.ts';
import { readKeyInfo } from '../../src/shell/rotation-store.ts';
import { vetAction } from '../../src/pure/proposal-vet.ts';
import type { RouteInput } from '../../src/shell/http.ts';
import { keyRoutes } from '../../src/shell/key-routes.ts';
import type { KeyRouteDeps } from '../../src/shell/key-routes.ts';
import { pasteRoutes } from '../../src/shell/paste.ts';
import type { Paste } from '../../src/shell/paste.ts';
import { openRotation } from '../../src/shell/rotation.ts';
import type { Rotation } from '../../src/shell/rotation.ts';
import { fakeOpenAi } from '../fakes/openai.ts';
import { adapterHttpTo, drive, seededRandom, tempDir } from '../kit/index.ts';
import { loopbackConnector } from '../support/loopback-connector.ts';
import { RP, approveWorld, wire } from '../support/approve-world.ts';
import type { PasteView } from '../support/routes-world.ts';

const PROJECT = 'proj_kbox_test';
const ADMIN = ['sk', 'admin', 'kbox-test-0123456789abcdefghijklmnopqrstuvwxyz'].join('-');

/** The approval half of core with rotation wired to it the way main-core does: an approval's executor reaches rotation once it is open. */
async function openAiWorld(t: TestContext) {
  const fake = await fakeOpenAi({ adminKey: ADMIN });
  t.after(() => fake.close());
  const deps: Pick<RegistryDeps, 'http'> = { http: adapterHttpTo(fake) };
  const registry = [createOpenAiEntry(deps as RegistryDeps)];
  let rotation: Rotation | undefined;
  const open = (): Rotation => {
    assert.ok(rotation);
    return rotation;
  };
  // The routes are listed before rotation exists: each answers from the list rotation makes.
  const shape = [...keyRoutes({} as KeyRouteDeps), ...pasteRoutes({} as Paste)];
  const routes = shape.map((r) => ({ ...r, run: (input: RouteInput) => open().routes.find((x) => x.method === r.method && x.path === r.path)?.run(input) ?? assert.fail(r.path) }));
  const w = await approveWorld(t, { routes, vet: vetAction(registry), executors: { add_key: (a) => open().executors.add_key?.(a) ?? assert.fail('no add_key executor') } });
  const source = createPlatformSource({ registry, meta: w.parts.meta, vault: w.parts.vault, keyInfo: (keyref) => readKeyInfo(w.parts.db, keyref) });
  rotation = openRotation({ parts: w.parts, approvals: w.core.approvals, approvalRecords: w.core.approvals, approvers: w.core.approvers, push: w.push, clock: w.clock, scheduler: w.clock, random: seededRandom(11), audit: w.parts.audit, source });
  const control = w.token('workstation', 'control');
  const api = (path: string, json: unknown) => w.call(path, { token: control, json });
  return { fake, registry, w, api, gens: open().store.gens };
}

type OpenAiWorld = Awaited<ReturnType<typeof openAiWorld>>;

/** The organization's admin key, pasted on the phone: the one master every new project key is made with. */
async function pasteMaster({ w, api }: OpenAiWorld): Promise<void> {
  const asked = await api('/api/keys', { platform: 'openai', name: 'OPENAI_ADMIN', projects: ['box'], scope: { items: ['organization:admin'] } });
  assert.equal(asked.status, 202, asked.body);
  const id = (asked.json() as { paste_task_id: string }).paste_task_id;
  const cookie = await w.view();
  const page = await w.call(`/p/${id}`, { cookie });
  assert.equal(page.status, 200, page.body);
  const view = page.json() as PasteView;
  const nonce = Uint8Array.from(Buffer.from(view.nonce_b64, 'base64url'));
  // The paste challenge of KBOX-12, written again here from the spec: the phone signs it.
  const challenge = createHash('sha256').update('kbox-v1-paste').update(view.paste_id).update(Buffer.from(view.digest_b64, 'base64url')).update(nonce).digest();
  const pasted = await w.call(`/p/${id}`, { cookie, json: { value: ADMIN, proof: wire(nonce, w.owner.prove(Uint8Array.from(challenge), RP)) } });
  assert.equal(pasted.status, 201, pasted.body);
}

async function approveOnly({ w }: OpenAiWorld): Promise<void> {
  const [item, ...more] = await w.queue();
  assert.ok(item);
  assert.equal(more.length, 0);
  const decided = await w.decide(item.approval_id, 'approve', w.proofFor(item));
  assert.deepEqual([decided.status, (decided.json() as { result: string }).result], [200, 'done'], decided.body);
}

test('KBOX-34 a key marked admin at POST /api/keys is approved, granted to a machine and then used by it through the relay', async (t) => {
  const world = await openAiWorld(t);
  const { fake, registry, w, api } = world;
  await pasteMaster(world);

  const asked = await api('/api/keys', { platform: 'openai', name: 'OPENAI_API_KEY', projects: ['shop'], scope: { items: [] }, location: { project: PROJECT }, mark_admin: true });
  assert.equal(asked.status, 202, asked.body);
  const { keyref, class: klass } = asked.json() as { keyref: string; class: string };
  assert.equal(klass, 'admin');
  await approveOnly(world);

  const pass = w.token('laptop', 'relay');
  const dir = await tempDir(t);
  const lendSocket = join(dir, 'lend.sock');
  const relaySocket = join(dir, 'relay.sock');
  const lend = createLendServer(
    createLendHandler({ meta: w.parts.meta, tokens: w.core.tokens.tokenStore, vault: w.parts.vault, audit: w.parts.audit, events: w.parts.events, registry, shapes: loadCredentialShapes(), clock: w.clock, minted: createMintedValues(w.clock), journal: () => undefined, locationOf: (ref) => readKeyInfo(w.parts.db, ref)?.location, deleting: (ref) => isDeleting(w.parts.db, ref), generations: (ref) => world.gens(ref) }),
    () => undefined,
  );
  await lend.listen(lendSocket);
  const egress = createEgress({ adapterHosts: adapterHostsOf(registry), listed: [], resolver: { resolve: () => Promise.resolve(['203.0.113.10']) }, connector: loopbackConnector(Number(new URL(fake.url).port)), scheduler: systemScheduler });
  const relay = createRelayServer({ registry, lend: createLendClient(lendSocket), egress, domain: 'box.example', journal: () => undefined });
  await relay.listen(relaySocket);
  t.after(async () => {
    await relay.stop();
    await lend.stop();
  });
  const call = () => drive(relaySocket).request({ path: `/r/${relayAddressOf(keyref)}/v1/models`, method: 'GET', headers: { authorization: `Bearer ${pass}`, 'x-kb-client-ip': '203.0.113.9' } });

  assert.equal((await call()).status, 403, 'not granted yet');
  const grant = await api('/api/proposals', { action: { kind: 'grant', keyref, machine: 'laptop' } });
  assert.equal(grant.status, 201, grant.body);
  await approveOnly(world);
  const used = await call();
  assert.equal(used.status, 200, used.body);

  // The value the upstream accepted was the new project key, not the admin key: with that key dropped at the platform, the call fails.
  const [made] = fake.keysOf(PROJECT).filter((k) => k.name !== 'Secret Key');
  assert.ok(made);
  fake.dropKey(made.id);
  assert.notEqual((await call()).status, 200);
});
