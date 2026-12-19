// The core process of the two-process rotation journey: src/main-core.ts's own startCore, run over the environment the service gets
// (KB_STATE_DIR, KB_SOCKET, KB_LEND_SOCKET, KB_DOMAIN, ...) with the in-memory fake platform as its one registry entry, because the real
// registry reaches real platform hosts. Run with `core` as the first argument it prints "listening" and stops on SIGTERM; run with no
// arguments (as `node --test` does to every file under test/) it does nothing.
import { startCore } from '../../src/main-core.ts';
import { systemClock, systemScheduler } from '../../src/shell/clock.ts';
import { systemRandom } from '../../src/shell/random.ts';
import { FakePlatformWorld } from '../fakes/platform.ts';
import { fakeEntry, issuerWith } from '../fakes/platform-entry.ts';
import type { KeyClass, Scope } from '../../src/ports/types.ts';
import { seededRandom } from '../kit/index.ts';

/** The seed the fake platform's master key comes from: the test makes the same one to put that master in the vault. */
export const PLATFORM_SEED = 41;

/** The scope's items name the class, as the box's scope lists do: `master`, `admin`, anything else ordinary. */
const classify = (scope: Scope): KeyClass => {
  const items = Array.isArray(scope['items']) ? scope['items'] : [];
  return items.includes('master') ? 'master' : items.includes('admin') ? 'admin' : 'ordinary';
};

if (process.argv[2] === 'core') {
  const platform = new FakePlatformWorld(seededRandom(PLATFORM_SEED));
  const journal = (code: string): void => void process.stderr.write(`core: ${code}\n`);
  const core = await startCore(process.env, { clock: systemClock, scheduler: systemScheduler, random: systemRandom, journal, registry: [fakeEntry(platform, { issuer: issuerWith(platform.issuer, { classify }) })] });
  process.once('SIGTERM', () => void core.stop().then(() => core.closed).then(() => process.exit(0), (error: unknown) => {
    journal(`close_failed ${error instanceof Error ? error.message : 'unknown'}`);
    process.exit(1);
  }));
  process.stdout.write('listening\n');
}
