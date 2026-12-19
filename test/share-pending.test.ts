// KBOX-33 as amended in revision 8 over the REAL share source: the file lists every `pending` generation of every key it lists (retired: false),
// and putGen emits one key.changed when it writes a pending row, so the file is rewritten while a pushed value is not yet promoted.
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { KeyShape } from '../src/ports/types.ts';
import { createMetaShareSource } from '../src/shell/share-source.ts';
import { createShareWriter } from '../src/shell/share-writer.ts';
import type { ShareWriter } from '../src/shell/share-writer.ts';
import { openShare } from './kit/reference-matcher.ts';
import { rawDocument } from './kit/share-store.ts';
import { lent, seededRandom, tempDir } from './kit/index.ts';
import { rotationWorld } from './support/rotation-world.ts';
import type { RotationWorld } from './support/rotation-world.ts';

const FAKE_SHAPE: KeyShape = { prefix: 'fk-', alphabet: 'hex', coreLength: { min: 32, max: 32 }, random: true };
const PASTED = `fk-${'ab'.repeat(16)}`;

// Copied from share-rotation.test.ts (shared helpers there stay as they are).
async function shareOver(t: TestContext, w: RotationWorld): Promise<ShareWriter> {
  const writer = createShareWriter({
    dir: join(await tempDir(t), 'share'),
    meta: w.parts.meta,
    signingKey: w.parts.share.signingKey,
    source: createMetaShareSource({
      meta: w.parts.meta,
      values: w.parts.share.values,
      shapeOf: (platform) => (platform === 'fake' ? FAKE_SHAPE : undefined),
      generations: (keyref: string) => w.store.gens(keyref),
    }),
    events: w.parts.events,
    hub: w.parts.hub,
    clock: w.clock,
    scheduler: w.clock,
    random: seededRandom(31),
    audit: w.parts.audit,
  });
  t.after(() => writer.stop());
  return writer;
}

/** What the reference matcher finds for `value` in the file as served now: the generation and retired flag of each find. */
function found(w: RotationWorld, writer: ShareWriter, value: string): readonly { gen: number; retired: boolean }[] {
  const file = writer.serve();
  const publicKey = w.parts.meta.shareState().publicKeyB64;
  assert.ok(publicKey !== null);
  const opened = openShare(file.bytes, publicKey);
  assert.ok(opened.ok, 'the file verifies with the published key');
  return opened.share.scan(rawDocument(value)).map((f) => ({ gen: f.gen, retired: f.retired }));
}

type Source = 'issuer' | 'paste';

/** Starts a rotation of an admin key; the run is held at `point`, where `during` reads the file. Returns what it read. */
async function rotateHeldAt(t: TestContext, source: Source, options: { failRedeploy?: boolean } = {}): Promise<{ readonly w: RotationWorld; readonly writer: ShareWriter; readonly keyref: string; readonly during: readonly { gen: number; retired: boolean }[]; readonly newValue: () => Promise<string> }> {
  const w = await rotationWorld(t, { klass: 'admin' });
  const keyref = await w.seedKey();
  const writer = await shareOver(t, w);
  await writer.start();
  if (source === 'paste') await w.platform.set(lent(Buffer.from(PASTED), 'paste:2'), w.platform.master());
  if (options.failRedeploy === true) w.destinations.redeployer.failNext();
  let during: readonly { gen: number; retired: boolean }[] = [];
  let heldStatus: string | undefined;
  w.checkpoints.hook = async (point) => {
    if (point !== 'pushed' || during.length > 0) return;
    heldStatus = w.store.gen(keyref, 2)?.status;
    await writer.idle();
    during = found(w, writer, source === 'paste' ? PASTED : await w.valueOf(keyref, 2));
  };
  w.orch.start(source === 'paste' ? { keyref, origin: 'owner', value: Buffer.from(PASTED) } : { keyref, origin: 'approval' });
  await w.settle();
  await writer.idle();
  assert.equal(heldStatus, 'pending', 'the file was read while the new generation was pending');
  return { w, writer, keyref, during, newValue: () => w.valueOf(keyref, 2) };
}

for (const source of ['issuer', 'paste'] as const) {
  test(`KBOX-33 a ${source} rotation held between steps 6 and 9 lists the pending generation, not retired; after promote it is current`, async (t) => {
    const r = await rotateHeldAt(t, source);
    assert.deepEqual(r.during, [{ gen: 2, retired: false }], 'listed once while pending');
    assert.equal(r.w.store.gen(r.keyref, 2)?.status, 'current');
    assert.deepEqual(found(r.w, r.writer, await r.newValue()), [{ gen: 2, retired: false }], 'listed as current after promote');
  });

  test(`KBOX-33 KBOX-17 a ${source} rotation that fails after the push lists the generation as grace (retired: true) until it is retired`, async (t) => {
    const r = await rotateHeldAt(t, source, { failRedeploy: true });
    assert.deepEqual(r.during, [{ gen: 2, retired: false }], 'listed while pending');
    assert.equal(r.w.store.gen(r.keyref, 2)?.status, 'grace');
    assert.deepEqual(found(r.w, r.writer, await r.newValue()), [{ gen: 2, retired: true }]);
  });
}

const keyChanged = (w: RotationWorld, keyref: string): number => w.events('key.changed').filter((e) => e.data['keyref'] === keyref).length;

test('KBOX-33 a pending putGen writes exactly one key.changed; a current one writes none', async (t) => {
  const w = await rotationWorld(t, { klass: 'admin' });
  const keyref = await w.seedKey();
  const before = keyChanged(w, keyref);
  w.store.putGen({ keyref, gen: 5, status: 'pending', platformKeyId: null, location: {} });
  assert.equal(keyChanged(w, keyref), before + 1, 'pending: one event');
  w.store.putGen({ keyref, gen: 5, status: 'grace', platformKeyId: null, location: {} });
  assert.equal(keyChanged(w, keyref), before + 1, 'control: a status change through putGen adds none');
  w.store.putGen({ keyref, gen: 6, status: 'current', platformKeyId: null, location: {} });
  assert.equal(keyChanged(w, keyref), before + 1, 'control: a current row adds none');
});
