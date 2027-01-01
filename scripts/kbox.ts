// `kbox`, the program that runs the key box from a workstation (never on the box): node scripts/kbox.ts <verb>. See `kbox help`.
import { hostname } from 'node:os';
import { setTimeout as delay } from 'node:timers/promises';
import { osErrorCode } from '../src/pure/errors.ts';
import { main } from './kbox/cli.ts';
import type { Deps } from './kbox/deps.ts';
import { httpsTransport } from './kbox/transport.ts';

export function systemDeps(): Deps {
  return {
    env: process.env,
    cwd: process.cwd(),
    hostname: hostname(),
    out: (line) => void process.stdout.write(`${line}\n`),
    err: (line) => void process.stderr.write(`${line}\n`),
    now: () => Date.now(),
    sleep: async (ms, signal) => {
      try {
        await delay(ms, undefined, signal === undefined ? {} : { signal });
      } catch (error) {
        if (signal?.aborted !== true) throw error;
      }
    },
    onInterrupt: (handler) => {
      process.once('SIGINT', handler);
      process.once('SIGTERM', handler);
      return () => {
        process.off('SIGINT', handler);
        process.off('SIGTERM', handler);
      };
    },
    send: httpsTransport,
  };
}

if (import.meta.main)
  process.exitCode = await main(process.argv.slice(2), systemDeps()).catch((error: unknown) => {
    // The fault's name and code only: its text could quote what was sent.
    process.stderr.write(`kbox failed unexpectedly (${osErrorCode(error) ?? (error instanceof Error ? error.name : 'unknown fault')}).\n`);
    return 1;
  });
