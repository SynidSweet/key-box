// KBOX-23, KBOX-55: a registry entry that declares a box key publisher declares the box key it publishes for; startup refuses one that does not.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { BoxKeyPublisher, PlatformEntry } from '../src/ports/platform.ts';
import { REGISTRY } from '../src/platforms/registry.ts';
import { RegistryRefused, assertRegistry, checkRegistry } from '../src/pure/profile.ts';
import { FakePlatformWorld } from './fakes/platform.ts';
import { fakeEntry } from './fakes/platform-entry.ts';
import { seededRandom } from './kit/index.ts';

const w = new FakePlatformWorld(seededRandom(4));
const publisher: BoxKeyPublisher = { publish: () => Promise.reject(new Error('not called')) };

const googleEntry = (): PlatformEntry => {
  const found = REGISTRY.find((e) => e.id === 'google');
  assert.ok(found?.boxKey !== undefined);
  return found;
};

test('KBOX-23 KBOX-55 an entry with boxKeyPublisher and no boxKey is refused at startup; the Google entry and an entry with neither pass', () => {
  const alone = fakeEntry(w, { boxKeyPublisher: publisher });
  assert.deepEqual(checkRegistry([alone]), { ok: false, code: 'box_key_publisher_alone', platform: 'fake' });
  assert.throws(() => assertRegistry([alone]), (e: unknown) => e instanceof RegistryRefused && e.message === 'registry check failed: box_key_publisher_alone (fake)');
  assert.deepEqual(checkRegistry([fakeEntry(w)]), { ok: true });
  assert.deepEqual(checkRegistry([{ ...googleEntry(), boxKeyPublisher: publisher }]), { ok: true });
  assert.deepEqual(checkRegistry(REGISTRY), { ok: true });
});
