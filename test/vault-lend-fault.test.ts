// KBOX-4: `lend` answers `unknown_key` only for a file that is not there (ENOENT, ENOTDIR); any other failure to stat it is `read_failed`, so a caller
// that reads `unknown_key` as absence (a spare marked lost, a value left out of the relay scanner or the share file) never acts on a fault.
// The filesystem fault in every test is a symlink loop: the directory is renamed aside and a symlink to its own path put in its place. Stat through
// it fails ELOOP for any uid, root included (it is not a permission check). It is undone in `t.after`. Values are synthetic (`kbox-test` filler).
import assert from 'node:assert/strict';
import { existsSync, readFileSync, renameSync, rmSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { KeyRow } from '../src/ports/meta.ts';
import type { KeyShape } from '../src/ports/types.ts';
import { VaultError } from '../src/pure/errors.ts';
import { isAbsence } from '../src/pure/absence.ts';
import { spareRef } from '../src/pure/spares.ts';
import { hashToken } from '../src/pure/tokens.ts';
import { createMetaShareSource } from '../src/shell/share-source.ts';
import { createFileVault } from '../src/shell/vault-fs.ts';
import { openShare } from './kit/reference-matcher.ts';
import { rawDocument } from './kit/share-store.ts';
import { tempDir, waitUntil } from './kit/index.ts';
import { isDeleting } from '../src/shell/deletion-store.ts';
import { createLendHandler, loadCredentialShapes } from '../src/shell/lend-core.ts';
import { createLendClient, createLendServer } from '../src/shell/lend-socket.ts';
import type { LendClient } from '../src/shell/lend-socket.ts';
import { createMintedValues } from '../src/shell/minted-values.ts';
import { readKeyInfo } from '../src/shell/rotation-store.ts';
import { TEST_REGISTRY } from './fixtures/profiles.ts';
import { lendWorld } from './support/lend-world.ts';
import type { LendWorld } from './support/lend-world.ts';
import { shareWorld } from './support/share-world.ts';
import { HOUR, addBound, addSpare, audited, notices, seedKey, settleWithoutTick, spareOf, spareWorld } from './support/spare-pool-world.ts';
import type { Probes, SpareWorld } from './support/spare-pool-world.ts';

/** The fixture where all six probes are proven: the settle job switches a bound spare off. */
const ALL_SIX = (p: Probes): readonly string[] => p.holdsInactive;

/**
 * Puts a symlink loop where the directory `dir` is (the directory moves aside first, so it can be restored). Answers the undo, which is also
 * run in `t.after`; running it twice does nothing the second time.
 */
function loopAt(t: TestContext, dir: string): () => void {
  const aside = `${dir}.aside`;
  renameSync(dir, aside);
  symlinkSync(dir, dir);
  let undone = false;
  const undo = (): void => {
    if (undone) return;
    undone = true;
    rmSync(dir, { force: true });
    // The world's own cleanup may already have removed the whole tree: nothing is left to restore then.
    if (existsSync(aside)) renameSync(aside, dir);
  };
  t.after(undo);
  return undo;
}

const failureOf = (run: () => unknown): { readonly failure: string | undefined; readonly errno: string | undefined } => {
  try {
    run();
  } catch (error) {
    assert.ok(error instanceof VaultError, 'the vault answers with its own error');
    return { failure: error.failure, errno: error.errno };
  }
  assert.fail('lend returned a value');
};

test('KBOX-4 lend answers unknown_key for a missing file and for a path through a file, and read_failed with ELOOP for a generation whose directory is a symlink loop', async (t) => {
  const root = join(await tempDir(t), 'vault');
  const vault = createFileVault(root);
  vault.put('openai/master', 1, Buffer.from('kbox-test-value'));
  vault.put('a', 1, Buffer.from('kbox-test-value'));
  assert.deepEqual(failureOf(() => vault.lend('openai/master', 2)), { failure: 'unknown_key', errno: undefined }, 'no such generation: ENOENT');
  assert.deepEqual(failureOf(() => vault.lend('nothing/here', 1)), { failure: 'unknown_key', errno: undefined }, 'no such directory: ENOENT');
  assert.deepEqual(failureOf(() => vault.lend('a/1', 1)), { failure: 'unknown_key', errno: undefined }, 'a path component that is a file: ENOTDIR');
  loopAt(t, join(root, 'openai', 'master'));
  assert.deepEqual(failureOf(() => vault.lend('openai/master', 1)), { failure: 'read_failed', errno: 'ELOOP' });
});

test('KBOX-4 only ENOENT and ENOTDIR are absence: EACCES, EIO, ELOOP, EPERM and a missing code are faults', () => {
  for (const code of ['ENOENT', 'ENOTDIR']) assert.equal(isAbsence(code), true, code);
  for (const code of ['EACCES', 'EIO', 'ELOOP', 'EPERM', 'EMFILE', 'ENAMETOOLONG', 'enoent', '', undefined]) assert.equal(isAbsence(code), false, String(code));
});

// --- a spare take (KBOX-71) --------------------------------------------------------------------------------------------------------------

const vaultOf = (s: SpareWorld): string => join(s.w.stateDir, 'vault');
const spareDir = (s: SpareWorld, keyref: string): string => join(vaultOf(s), spareRef(keyref));
const runsOf = (s: SpareWorld, keyref: string) => s.w.rotation.store.runs().filter((r) => r.keyref === keyref);
const eventsOf = (s: SpareWorld, kind: string) => s.w.parts.events.after(0).filter((e) => e.kind === kind);

/** Lets the started run work until it waits, then past the wait its rollback makes on the clock, until it is over. */
async function rolledBack(s: SpareWorld): Promise<void> {
  await s.w.rotation.orchestrator.idle();
  s.w.clock.advance(HOUR);
  await s.w.rotation.orchestrator.idle();
}

test('KBOX-71 a fault on an active spare\'s directory during a take fails the step and marks no spare dead, with no spare_lost notice', async (t) => {
  const s = await spareWorld(t);
  const keyref = seedKey(s.w, { name: 'APP', class: 'admin' });
  const spare = addBound(s, keyref, 'FA01');
  assert.equal(spareOf(s, keyref, spare.seq).platformState, 'active', 'an active spare needs no switching on: nothing is touched');
  loopAt(t, spareDir(s, keyref));
  s.w.rotation.orchestrator.start({ keyref, origin: 'spare' });
  await rolledBack(s);
  assert.deepEqual(runsOf(s, keyref).map((r) => r.state), ['failed']);
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.deadCode, row.runId], ['held', null, null], 'released back to the pool, never dead');
  assert.equal(notices(s.w, 'spare_lost'), 0);
  assert.deepEqual(audited(s.w, 'spare.dead'), []);
  assert.deepEqual(s.control.calls, [], 'an active spare is not switched');
  assert.deepEqual(audited(s.w, 'rotation.drive_failed').map((e) => e.ref), runsOf(s, keyref).map((r) => r.runId), 'the run took the drive-failure path');
});

test('KBOX-71 a fault after activating an inactive spare fails and rolls back the run: rotation.failed is sent, the spare is held again with its state active, nothing is marked dead and no spare_lost notice is sent; the settle job then switches the spare off', async (t) => {
  const s = await spareWorld(t, { proven: ALL_SIX });
  const keyref = seedKey(s.w, { name: 'APP', class: 'admin' });
  const spare = addBound(s, keyref, 'FB01');
  await settleWithoutTick(s);
  assert.deepEqual([spareOf(s, keyref, spare.seq).status, spareOf(s, keyref, spare.seq).platformState], ['held', 'inactive'], 'the spare waits switched off');
  assert.equal(s.control.keys.get('pk_FB01')?.status, 'inactive');
  const undo = loopAt(t, spareDir(s, keyref));
  s.w.rotation.orchestrator.start({ keyref, origin: 'spare' });
  await rolledBack(s);
  assert.deepEqual(runsOf(s, keyref).map((r) => r.state), ['failed']);
  assert.equal(eventsOf(s, 'rotation.failed').length, 1, 'the run is marked failed');
  assert.ok(s.w.push.sent.length > 0, 'and the owner is pushed (an admin key)');
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.deadCode, row.runId, row.platformState], ['held', null, null, 'active'], 'released, still recorded switched on');
  assert.equal(s.control.keys.get('pk_FB01')?.status, 'active', 'and switched on at the platform');
  assert.deepEqual(audited(s.w, 'spare.state_set').map((e) => [e.detail['to'], e.detail['outcome']]), [['inactive', 'done'], ['active', 'done']]);
  assert.equal(notices(s.w, 'spare_lost'), 0);
  assert.deepEqual(audited(s.w, 'spare.dead'), []);
  undo();
  await settleWithoutTick(s);
  assert.equal(s.control.keys.get('pk_FB01')?.status, 'inactive', 'the settle job switches it off again');
  assert.equal(spareOf(s, keyref, spare.seq).platformState, 'inactive');
});

test('KBOX-73 a fault on the spare root marks no spare lost in the tick', async (t) => {
  const s = await spareWorld(t);
  const keyref = seedKey(s.w, { name: 'APP', class: 'admin' });
  const spare = addSpare(s, keyref, 'FC01');
  loopAt(t, spareDir(s, keyref));
  s.w.rotation.tick();
  const row = spareOf(s, keyref, spare.seq);
  assert.deepEqual([row.status, row.deadCode], ['held', null], 'the listing failed: the file may be there');
  assert.equal(notices(s.w, 'spare_lost'), 0);
  assert.deepEqual(audited(s.w, 'spare.dead'), []);
});

// --- the relay scanner (KBOX-14) -------------------------------------------------------------------------------------------------------

/**
 * A second lend server over the world's own core, with the server's journal kept (the world's server keeps none): the handler is the one the
 * world builds (lend-world.ts), so what core does with a fault is what is observed.
 */
async function journaledLend(t: TestContext, w: LendWorld): Promise<{ readonly client: LendClient; readonly journal: readonly string[] }> {
  const journal: string[] = [];
  const handler = createLendHandler({
    meta: w.core.meta,
    tokens: w.core.meta,
    vault: w.core.vault,
    audit: w.core.audit,
    events: w.core.events,
    registry: TEST_REGISTRY,
    shapes: loadCredentialShapes(),
    clock: w.clock,
    minted: createMintedValues(w.clock),
    journal: (code) => void journal.push(code),
    locationOf: (keyref) => readKeyInfo(w.core.db, keyref)?.location,
    deleting: (keyref) => isDeleting(w.core.db, keyref),
  });
  const server = createLendServer(handler, (code) => void journal.push(code));
  const socket = join(w.dir, 'faulted.sock');
  await server.listen(socket);
  t.after(() => server.stop());
  return { client: createLendClient(socket), journal };
}

test('KBOX-14 a live generation the vault cannot read at lend refuses the relayed response, journaled lend_handler_failed, instead of scanning without it', async (t) => {
  const w = await lendWorld(t);
  const { client, journal } = await journaledLend(t, w);
  const pass = w.enrol('laptop');
  w.addKey({ keyref: 'adminkey1', value: Buffer.from('kbox-test-granted-value-0123456789'), grants: ['laptop'] });
  const other = Buffer.from('kbox-test-other-value-0123456789abcdef');
  w.addKey({ keyref: 'otherkey01', value: other, cls: 'master' });
  const undo = loopAt(t, join(w.dir, 'state', 'vault', 'otherkey01'));
  const request = { op: 'scan', token_hash: hashToken(pass), keyref: 'adminkey1' } as const;
  const refused = await client.scan(request).then(
    (answer) => ({ threw: false as const, answer }),
    (error: unknown) => ({ threw: true as const, error }),
  );
  if (!refused.threw && refused.answer.ok) refused.answer.session.close();
  assert.ok(refused.threw || !refused.answer.ok, 'no scan session was opened: no response can pass without the value held');
  await waitUntil(() => journal.includes('lend_handler_failed'), 'core to journal the failed handler');
  assert.deepEqual([...new Set(journal)], ['lend_handler_failed']);
  undo();
  const opened = await client.scan(request);
  assert.ok(opened.ok, 'the scan opens again once the fault clears');
  const hit = await opened.session.feed(Buffer.from(`{"echo":"${other.toString()}"}`));
  opened.session.close();
  assert.deepEqual(hit, { kind: 'hit', reason: 'value' }, 'and the value that could not be read is held again');
});

// --- the share rebuild (KBOX-33) -------------------------------------------------------------------------------------------------------

const SHAPE: KeyShape = { prefix: 'kb-', alphabet: 'hex', coreLength: { min: 32, max: 32 }, random: true };
const VALUE = `kb-${'ab'.repeat(16)}`;
const KEY_ROW: KeyRow = {
  keyref: 'openai/share_key',
  platform: 'openai',
  name: 'SHARE_KEY',
  projects: ['shop'],
  class: 'admin',
  status: 'works',
  gen_current: 1,
  schedule: { rotate_every_days: 30, grace_hours: 24, next_due_at: null, expires_at: null },
  coverage: null,
  last_use_at: null,
};

test('KBOX-33 a live generation the vault cannot read fails the share rebuild with share.refresh_failed audited, the previous share file stays byte for byte, and the rebuild succeeds once the fault clears', async (t) => {
  const w = await shareWorld(t, { source: (core) => createMetaShareSource({ meta: core.meta, values: core.share.values, shapeOf: () => SHAPE }) });
  w.core.vault.put(KEY_ROW.keyref, 1, Buffer.from(VALUE));
  w.core.meta.putKey(KEY_ROW);
  await w.writer.idle();
  const file = join(w.shareDir, 'share.json');
  const before = readFileSync(file);
  const publicKey = w.core.meta.snapshot().box.share_public_key_ed25519_b64;
  assert.ok(publicKey !== null);
  const holdsValue = (bytes: Uint8Array): boolean => {
    const opened = openShare(bytes, publicKey);
    assert.ok(opened.ok, 'the file verifies');
    return opened.share.scan(rawDocument(VALUE)).length > 0;
  };
  assert.ok(holdsValue(before), 'the first file holds the key\'s value');

  const undo = loopAt(t, join(w.core.stateDir, 'vault', 'openai', 'share_key'));
  w.core.meta.putKey(KEY_ROW);
  await w.writer.idle();
  assert.deepEqual(w.failures(), ['refresh_failed'], 'the failed refresh is audited with a fixed code');
  assert.equal(Buffer.compare(readFileSync(file), before), 0, 'the previous file stays, byte for byte');
  assert.throws(() => w.writer.serve(), { code: 'unavailable', detail: { code: 'share_stale' } }, 'and it is not served as current');

  undo();
  w.core.clock.advance(HOUR);
  await w.writer.idle();
  assert.doesNotThrow(() => w.writer.serve(), 'the writer retried and the rebuild succeeded');
  assert.ok(holdsValue(readFileSync(file)), 'the file holds the value again');
  assert.deepEqual(w.failures(), ['refresh_failed'], 'no second failure');
});
