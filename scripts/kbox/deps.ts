// What `kbox` takes from the process. A test hands in its own.
import type { Transport } from './transport.ts';

export interface Deps {
  readonly env: NodeJS.ProcessEnv;
  readonly cwd: string;
  readonly hostname: string;
  readonly out: (line: string) => void;
  readonly err: (line: string) => void;
  readonly now: () => number;
  /** Resolves after `ms`, or as soon as `signal` aborts. */
  readonly sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** Calls `handler` once when the user stops the program, which then goes on until it returns; the result stops the listening. */
  readonly onInterrupt: (handler: () => void) => () => void;
  readonly send: Transport;
}
