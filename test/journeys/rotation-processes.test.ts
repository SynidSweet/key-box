// J3, as the spec states it: the real core (src/main-core.ts, with the fake platform as its registry) and the real kb-relay entry
// (src/main-relay.ts) are two processes on unix sockets in a temp directory, joined only by the lend socket. The journey is a full
// rotation of an ordinary key with its delivery and ack, driven through the machine API socket. Real time runs here (the processes
// take no fake clock), so the grace end a day later stays with test/journeys/ordinary-rotation.test.ts, which advances a TimedClock.
import assert from 'node:assert/strict';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { hashToken, newToken } from '../../src/pure/tokens.ts';
import { openCore } from '../../src/shell/core.ts';
import { createRotationStore } from '../../src/shell/rotation-store.ts';
import { FakePlatformWorld } from '../fakes/platform.ts';
import { TimedClock, drive, seededRandom, settle, startNode, tempDir } from '../kit/index.ts';
import { PLATFORM_SEED } from './core-process.ts';

const CORE = new URL('./core-process.ts', import.meta.url).pathname;
const MAIN_RELAY = new URL('../../src/main-relay.ts', import.meta.url).pathname;
const MASTER = 'fake/team/MASTER_TOKEN';
const KEYREF = 'fake/shop/OPENAI_KEY';

/** Polls `ask` until it answers a value, failing after `timeoutMs` of real time and naming `what`. */
async function eventually<T>(ask: () => Promise<T | undefined>, what: string, timeoutMs = 20_000): Promise<T> {
  const deadline = performance.now() + timeoutMs;
  for (;;) {
    const answer = await ask();
    if (answer !== undefined) return answer;
    if (performance.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await settle();
  }
}

/** A state directory holding mission control's token, a relay pass and the fake platform's master key, before either process starts. */
async function seededBox(t: TestContext) {
  const dir = await tempDir(t);
  const stateDir = join(dir, 'state');
  mkdirSync(stateDir, { recursive: true });
  const clock = new TimedClock(Date.now());
  const random = seededRandom(5);
  const control = newToken(random);
  const pass = newToken(random);
  const core = openCore({ stateDir, clock, scheduler: clock, random });
  core.meta.addMachine({ label: 'mission-control', scope: 'control', tokenSha256: hashToken(control), enrolledAt: clock.now() });
  core.meta.addMachine({ label: 'laptop', scope: 'relay', tokenSha256: hashToken(pass), enrolledAt: clock.now() });
  core.meta.putKey({ keyref: MASTER, platform: 'fake', name: 'MASTER_TOKEN', projects: ['team'], class: 'master', status: 'works', gen_current: 1, schedule: { rotate_every_days: 90, grace_hours: 24, next_due_at: null, expires_at: null }, coverage: null, last_use_at: null });
  core.vault.put(MASTER, 1, new FakePlatformWorld(seededRandom(PLATFORM_SEED)).masterBytes);
  createRotationStore(core.db, clock, core.hub).putKeyInfo(MASTER, { scopeItems: ['master'], location: {}, rotatedAt: clock.now(), markAdmin: false });
  core.close();
  return { dir, stateDir, control, pass, httpSocket: join(dir, 'http.sock'), lendSocket: join(dir, 'lend.sock'), relaySocket: join(dir, 'relay.sock') };
}

test('J3 KBOX-34 KBOX-51 KBOX-3 core and kb-relay as two processes: an ordinary key is made, delivered and acknowledged, then rotated on request; the new generation is delivered, the old value is not the new one, and neither value reaches the relay process', async (t) => {
  const box = await seededBox(t);
  const core = startNode(t, [CORE, 'core'], box.dir, { KB_STATE_DIR: box.stateDir, KB_SOCKET: box.httpSocket, KB_LEND_SOCKET: box.lendSocket, KB_DOMAIN: 'box.example', KB_INSTALL_RESULTS: join(box.dir, 'results'), KB_CURRENT: join(box.dir, 'current') });
  await core.ready('listening');
  const relay = startNode(t, [MAIN_RELAY], box.dir, { KB_RELAY_SOCKET: box.relaySocket, KB_LEND_SOCKET: box.lendSocket, KB_DOMAIN: 'box.example' });
  await relay.ready('keybox relay listening');

  const control = drive(box.httpSocket);
  const api = (path: string, json?: unknown) =>
    control.request({ path, method: json === undefined ? 'GET' : 'POST', headers: { 'x-kb-client-ip': '203.0.113.9', authorization: `Bearer ${box.control}`, ...(json === undefined ? {} : { 'content-type': 'application/json' }) }, ...(json === undefined ? {} : { body: JSON.stringify(json) }) });
  const ack = (id: string) => control.request({ path: `/api/deliveries/${id}/ack`, method: 'POST', headers: { 'x-kb-client-ip': '203.0.113.9', authorization: `Bearer ${box.control}` } });
  const deliveries = async (): Promise<{ delivery_id: string; gen: number }[]> => ((await api('/api/deliveries')).json() as { deliveries: { delivery_id: string; gen: number }[] }).deliveries;

  const made = await api('/api/keys', { platform: 'fake', name: 'OPENAI_KEY', projects: ['shop'], scope: { items: ['read'] }, destinations: [{ kind: 'workstation', target: '' }] });
  assert.equal(made.status, 201, made.body);
  const first = await deliveries();
  assert.deepEqual(first.map((d) => d.gen), [1]);
  const oldValue = (await api(`/api/deliveries/${first[0]?.delivery_id}/value`)).body;
  assert.match(oldValue, /^fk-[0-9a-f]{32}$/);
  assert.equal((await ack(first[0]?.delivery_id ?? '')).status, 200);
  assert.deepEqual(await deliveries(), [], 'an acknowledged delivery is gone');

  const run = await api('/api/rotations', { keyref: KEYREF });
  assert.equal(run.status, 201, run.body);
  const second = await eventually(async () => {
    const offered = await deliveries();
    return offered.find((d) => d.gen === 2);
  }, 'the new generation to be offered for the workstation');
  const newValue = (await api(`/api/deliveries/${second.delivery_id}/value`)).body;
  assert.match(newValue, /^fk-[0-9a-f]{32}$/);
  assert.notEqual(newValue, oldValue);
  assert.equal((await ack(second.delivery_id)).status, 200);
  const meta = (await api('/api/meta')).json() as { keys: { keyref: string; gen_current: number }[] };
  assert.deepEqual(meta.keys.filter((k) => k.keyref === KEYREF).map((k) => k.gen_current), [2]);
  const events = (await api('/api/events?since=0')).json() as { events: { kind: string }[] };
  assert.equal(events.events.some((e) => e.kind === 'rotation.failed'), false);

  // The relay process, joined to core by the lend socket only, answers for its machine and never held either value.
  const grants = await drive(box.relaySocket).request({ path: '/r/_/grants', headers: { authorization: `Bearer ${box.pass}`, 'x-kb-client-ip': '203.0.113.9' } });
  assert.deepEqual([grants.status, JSON.parse(grants.body)], [200, { machine: 'laptop', grants: [] }]);
  const relayExit = await relay.stop();
  const coreExit = await core.stop();
  assert.deepEqual([relayExit.status, coreExit.status], [0, 0], `${relayExit.stderr}${coreExit.stderr}`);
  for (const [where, text] of Object.entries({ 'relay stdout': relayExit.stdout, 'relay stderr': relayExit.stderr, 'core stdout': coreExit.stdout, 'core stderr': coreExit.stderr })) {
    for (const value of [oldValue, newValue]) assert.equal(text.includes(value), false, `${where} holds a key value`);
  }
});
