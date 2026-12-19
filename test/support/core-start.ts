// What `startCore` is handed to run in this process: a fresh state directory, a TimedClock and a seeded random, so a test only adds the
// environment values and the registry it is about. Run directly, this file does nothing.
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import type { CoreRuntime } from '../../src/main-core.ts';
import { TimedClock, seededRandom, tempDir } from '../kit/index.ts';

export interface CoreInputs {
  /** The environment of a core with no domain: state, socket, install results and release link in a temp directory. */
  readonly env: Readonly<Record<string, string>>;
  /** Where core listens; absent until it has started. */
  readonly socket: string;
  /** The runtime with no registry of its own: a test adds one. */
  readonly runtime: CoreRuntime;
}

export async function coreInputs(t: TestContext): Promise<CoreInputs> {
  const dir = await tempDir(t);
  mkdirSync(join(dir, 'results'));
  const clock = new TimedClock(1_700_000_000_000);
  const socket = join(dir, 'http.sock');
  return {
    env: { KB_STATE_DIR: join(dir, 'state'), KB_SOCKET: socket, KB_INSTALL_RESULTS: join(dir, 'results'), KB_CURRENT: join(dir, 'current') },
    socket,
    runtime: { clock, scheduler: clock, random: seededRandom(3), journal: () => undefined },
  };
}
