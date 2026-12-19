// KBOX-47 (revision 9): core builds one HTTP client of caller `identity` and hands it only to its registry as `RegistryDeps.identityHttp`.
// Through `startCore`, the real gate judges what each client may reach: the identity client reaches nothing but its listed host, and the
// adapters' client is refused that host. The client itself opens its socket as the caller it was built for.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { HttpTransportError } from '../src/ports/http.ts';
import type { AdapterHttp, HttpRequest } from '../src/ports/http.ts';
import type { RegistryDeps } from '../src/ports/platform.ts';
import { createRegistry } from '../src/platforms/registry.ts';
import { startCore } from '../src/main-core.ts';
import { createAdapterHttp } from '../src/shell/adapter-http.ts';
import { EgressRefused } from '../src/shell/egress.ts';
import type { Caller, Egress } from '../src/shell/egress.ts';
import { TimedClock } from './kit/index.ts';
import { coreInputs } from './support/core-start.ts';

/** The code of the transport failure a call ends in, or `answered`. */
async function failure(http: AdapterHttp, request: HttpRequest): Promise<string> {
  try {
    await http.request(request);
    return 'answered';
  } catch (error) {
    if (error instanceof HttpTransportError) return error.code;
    throw error;
  }
}

/** Core started in this process with a registry builder that keeps the deps core hands it. */
async function coreDeps(t: TestContext): Promise<RegistryDeps> {
  const { env, runtime } = await coreInputs(t);
  const kept: { deps?: RegistryDeps } = {};
  const core = await startCore(env, {
    ...runtime,
    registry: (deps) => {
      kept.deps = deps;
      return createRegistry(deps);
    },
  });
  t.after(() => core.stop());
  assert.ok(kept.deps !== undefined, 'core built its registry');
  return kept.deps;
}

test('KBOX-47 core hands its registry an identity client, and the gate refuses it every host but the listed one: sts.googleapis.com is the wrong caller', async (t) => {
  const deps = await coreDeps(t);
  assert.ok(deps.identityHttp !== undefined);
  assert.equal(await failure(deps.identityHttp, { method: 'POST', url: 'https://sts.googleapis.com/v1/token' }), 'refused');
  assert.equal(await failure(deps.identityHttp, { method: 'GET', url: 'https://undeclared.example.com/' }), 'refused');
});

test('KBOX-47 the adapters\' client is refused iam.googleapis.com by the gate (the wrong caller), before any lookup', async (t) => {
  const deps = await coreDeps(t);
  assert.equal(await failure(deps.http, { method: 'GET', url: 'https://iam.googleapis.com/v1/x' }), 'refused');
});

// --- the client opens its socket as the caller it was built for -----------------------------------------------------------------

const recordingEgress = (callers: Caller[]): Egress => ({
  open: (caller) => {
    callers.push(caller);
    return Promise.reject(new EgressRefused('connect_failed'));
  },
});

const CALL: HttpRequest = { method: 'GET', url: 'https://iam.googleapis.com/v1/x' };

test('KBOX-47 createAdapterHttp given caller identity opens its sockets as identity', async () => {
  const callers: Caller[] = [];
  const clock = new TimedClock(0);
  await failure(createAdapterHttp({ egress: recordingEgress(callers), scheduler: clock, caller: 'identity' }), CALL);
  assert.deepEqual(callers, ['identity']);
});

test('KBOX-47 control: createAdapterHttp given no caller opens its sockets as adapter', async () => {
  const callers: Caller[] = [];
  const clock = new TimedClock(0);
  await failure(createAdapterHttp({ egress: recordingEgress(callers), scheduler: clock }), CALL);
  assert.deepEqual(callers, ['adapter']);
});
