// KBOX-6: an installed release stays only when core and the relay both answer the installer's question. Here the two real programs run
// from a release directory through `current`, as the units start them, and the installer's own units port asks. Stand-ins answered in
// every other test, and the relay had no answer at all: in the emulated machine of scripts/vm-rehearsal a sound update was rolled back.
import assert from 'node:assert/strict';
import { cpSync, mkdirSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import { startNode, tempDir } from './kit/index.ts';
import { systemClock } from '../src/shell/clock.ts';
import { answersRelease, systemdUnits } from '../src/shell/systemd.ts';

const repo = new URL('../', import.meta.url).pathname;
const H = 'ab'.repeat(32);
const OTHER = 'cd'.repeat(32);

interface Box {
  readonly dir: string;
  readonly core: string;
  readonly relay: string;
  readonly env: Readonly<Record<string, string>>;
}

/** `releases/<H>` with this repository's programs, and `current` linked to it. */
async function box(t: TestContext): Promise<Box> {
  const dir = await tempDir(t);
  const release = join(dir, 'releases', H);
  for (const part of ['src', 'deploy', 'package.json']) cpSync(join(repo, part), join(release, part), { recursive: true });
  symlinkSync(release, join(dir, 'current'));
  for (const made of ['results', 'state']) mkdirSync(join(dir, made));
  const core = join(dir, 'core.sock');
  const relay = join(dir, 'relay.sock');
  return { dir, core, relay, env: { KB_STATE_DIR: join(dir, 'state'), KB_SOCKET: core, KB_LEND_SOCKET: join(dir, 'lend.sock'), KB_RELAY_SOCKET: relay, KB_INSTALL_RESULTS: join(dir, 'results'), KB_CURRENT: join(dir, 'current'), KB_DOMAIN: 'keybox.tailnet-example.ts.net' } };
}

test('KBOX-6 the real core and the real relay, started from a release, both answer the installer with that release: a sound update passes its health check', async (t) => {
  const b = await box(t);
  const core = startNode(t, [join(b.dir, 'current', 'src', 'main-core.ts')], b.dir, b.env);
  const relay = startNode(t, [join(b.dir, 'current', 'src', 'main-relay.ts')], b.dir, b.env);
  await Promise.all([core.ready('listening'), relay.ready('listening')]);
  assert.equal(await answersRelease(b.core, H), true, 'core');
  assert.equal(await answersRelease(b.relay, H), true, 'the relay');
  const units = systemdUnits({ systemctl: '/bin/true', units: [], healthSockets: [b.core, b.relay], clock: systemClock, wait: () => Promise.resolve() });
  assert.equal(await units.healthCheck(H, systemClock.now() + 5_000), true);
  assert.equal(await answersRelease(b.relay, OTHER), false, 'the relay does not pass for another release');
  assert.doesNotMatch(relay.stderr(), /pre_auth/, 'the question is no refused call');
});
