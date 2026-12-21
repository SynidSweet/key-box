// KBOX-71: the platform side of a rotation that takes a spare. A verifier whose answer for each value a test names, with answers a test can
// put in front of the honest one (one per call, whatever the value), and a retirer that records which old values it was asked to end.
// Values are synthetic: nothing here talks to a real platform.
import type { Retirer, Verifier } from '../../src/ports/issuer.ts';
import type { Lent } from '../../src/ports/types.ts';

export type Verdict = 'ok' | 'rejected' | 'unreachable';

const textOf = (key: Lent): Promise<string> => key.use((bytes) => Promise.resolve(Buffer.from(bytes).toString('utf8')));

/** Answers `ok` for `accepted`, `unreachable` for `unreachable`, `rejected` for anything else; `script` answers first, one per call. */
export class TakeVerifier {
  readonly accepted = new Set<string>();
  readonly unreachable = new Set<string>();
  /** Answers given before the honest one, one per call in order, whatever the value. */
  readonly script: Verdict[] = [];
  /** Every value it was asked about, in order. */
  readonly seen: string[] = [];

  readonly verifier: Verifier = {
    verify: async (key) => {
      const text = await textOf(key);
      this.seen.push(text);
      const told = this.script.shift();
      if (told !== undefined) return told;
      if (this.unreachable.has(text)) return 'unreachable';
      return this.accepted.has(text) ? 'ok' : 'rejected';
    },
  };
}

/** A retirer that ends nothing and records every old value it was asked to end (KBOX-51 step 10 for a pasted generation). */
export class RecordingRetirer {
  readonly retired: string[] = [];

  readonly retirer: Retirer = {
    retire: async (old) => {
      this.retired.push(await textOf(old));
      return 'retired';
    },
  };
}
