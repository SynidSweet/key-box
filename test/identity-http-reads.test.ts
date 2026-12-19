// KBOX-47 (revision 9): `RegistryDeps.identityHttp` is read only by the box key's JWKS publisher (src/platforms/google/jwks-publish.ts). The
// check `identity http reads` is shown red on trees that read it elsewhere and green on the repo's own tree and on trees that only pass the
// deps on. The check lives in test/arch/identity-http-reads.ts; test/arch.test.ts has no row for it.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { checkIdentityHttpReads } from './arch/identity-http-reads.ts';
import { REPO_ROOT, materialise, withChanges } from './arch/fixture.ts';
import type { Tree } from './arch/fixture.ts';

/** RegistryDeps as the ports declare it, and the publisher reading its `identityHttp`; a planted file reads it beside them. */
const DEPS_TYPES: Record<string, string> = {
  'src/ports/platform.ts': 'export interface Http {\n  readonly send: () => number;\n}\nexport interface RegistryDeps {\n  readonly clock: number;\n  readonly identityHttp?: Http;\n}\n',
  'src/platforms/google/jwks-publish.ts': "import type { RegistryDeps } from '../../ports/platform.ts';\nexport const send = (deps: RegistryDeps) => deps.identityHttp?.send();\n",
};
const planted = (file: string, code: string): Tree => withChanges({ ...DEPS_TYPES, [file]: code });
const DEPS_IMPORT = (from: string): string => `import type { RegistryDeps } from '${from}';\n`;

async function found(t: TestContext, tree: Tree): Promise<string[]> {
  return (await checkIdentityHttpReads(await materialise(t, tree, {}))).map((v) => v.code);
}

test("KBOX-47 the repo's own tree passes the identity http reads check", async () => {
  assert.deepEqual(await checkIdentityHttpReads(REPO_ROOT), []);
});

for (const [name, file, code] of [
  ['a property access in another google file', 'src/platforms/google/minter.ts', `${DEPS_IMPORT('../../ports/platform.ts')}export const f = (deps: RegistryDeps) => deps.identityHttp;\n`],
  ['a destructuring in the google entry', 'src/platforms/google/index.ts', `${DEPS_IMPORT('../../ports/platform.ts')}export const f = ({ identityHttp }: RegistryDeps) => identityHttp;\n`],
  ['an element access in another adapter', 'src/platforms/other/index.ts', `${DEPS_IMPORT('../../ports/platform.ts')}export const f = (deps: RegistryDeps) => deps['identityHttp'];\n`],
  ['an optional call on a Pick in the shell', 'src/shell/x.ts', `${DEPS_IMPORT('../ports/platform.ts')}export const f = (deps: Pick<RegistryDeps, 'identityHttp'>) => deps.identityHttp?.send();\n`],
] as const) {
  test(`KBOX-47 a read of RegistryDeps' identityHttp outside the JWKS publisher is refused: ${name}`, async (t) => {
    assert.ok((await found(t, planted(file, code))).includes('identityhttp-read'));
  });
}

test('KBOX-47 controls: the publisher\'s own read, an identityHttp member of another type, and passing the deps on whole pass the check', async (t) => {
  const code = `${DEPS_IMPORT('../../ports/platform.ts')}import { send } from './jwks-publish.ts';\nexport const f = (deps: RegistryDeps) => send(deps);\nexport const g = (o: { identityHttp: (k: string) => number }) => o.identityHttp('k') + o['identityHttp']('k');\nexport const h = (deps: RegistryDeps) => ({ ...deps, clock: deps.clock });\n`;
  assert.deepEqual(await found(t, planted('src/platforms/google/index.ts', code)), []);
});
