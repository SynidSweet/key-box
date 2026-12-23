// KBOX-47 (revision 10): the only adapter HTTP client of caller `identity` in src/ is the one main-core.ts builds. The check lives in
// test/arch/identity-client.ts; test/arch.test.ts has no row for it.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkIdentityClient } from './arch/identity-client.ts';
import { REPO_ROOT, materialise, withChanges } from './arch/fixture.ts';

const CORE = "import { createAdapterHttp } from './http.ts';\nexport const identity = createAdapterHttp({ caller: 'identity' });\n";
const HTTP = 'export const createAdapterHttp = (deps: { caller?: string }) => deps;\n';
const SECOND = "import { createAdapterHttp } from '../http.ts';\nexport const second = createAdapterHttp({ caller: 'identity' });\n";

test("KBOX-47 KBOX-55 the only caller-identity adapter client in src/ is main-core's", async () => {
  assert.deepEqual(await checkIdentityClient(REPO_ROOT), []);
});

test('KBOX-47 KBOX-55 negative control: the checker reports a second client, in another file or in main-core, and a main-core with none', async (t) => {
  const run = async (changes: Record<string, string>): Promise<string[]> =>
    (await checkIdentityClient(await materialise(t, withChanges({ 'src/http.ts': HTTP, 'src/main-core.ts': CORE, ...changes }), {}))).map((v) => `${v.code} ${v.file}`);
  assert.deepEqual(await run({}), []);
  assert.deepEqual(await run({ 'src/shell/second.ts': SECOND }), ['identity-client src/shell/second.ts']);
  assert.deepEqual(await run({ 'src/main-core.ts': `${CORE}export const again = createAdapterHttp({ caller: 'identity' });\n` }), ['identity-client src/main-core.ts']);
  assert.deepEqual(await run({ 'src/main-core.ts': 'export const none = 1;\n' }), ['identity-client src/main-core.ts']);
  assert.deepEqual(await run({ 'src/shell/adapter.ts': SECOND.replace('identity', 'adapter') }), []);
});
