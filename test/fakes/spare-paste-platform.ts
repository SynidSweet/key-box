// KBOX-69: the platform side of a spare paste. A verifier whose answer for each value a test names, and which a test can hold so that
// two submits are both inside their verifier call at once; and the in-memory spare control (`FakeSpareControl`) counting its listings.
// Values are synthetic: nothing here talks to a real platform.
import type { SpareListing, Verifier } from '../../src/ports/issuer.ts';
import type { Lent } from '../../src/ports/types.ts';
import { FakeSpareControl } from './anthropic-keys-admin.ts';

const textOf = (key: Lent): Promise<string> => key.use((bytes) => Promise.resolve(Buffer.from(bytes).toString('utf8')));

/** A verifier that answers `ok` for `accepted`, `unreachable` for `unreachable`, `rejected` for anything else; held calls wait for `release`. */
export class HeldVerifier {
  readonly accepted = new Set<string>();
  readonly unreachable = new Set<string>();
  /** After this many calls the verifier no longer applies to any key (the registry lost it mid-submit); undefined: it always applies. */
  withdrawAfter: number | undefined = undefined;
  /** Every value it was asked about, in order. */
  readonly seen: string[] = [];
  #gate: Promise<void> | undefined;
  #open: (() => void) | undefined;

  /** From now on every call waits, after it is recorded in `seen`, until `release()`. */
  hold(): void {
    this.#gate = new Promise((resolve) => {
      this.#open = resolve;
    });
  }

  release(): void {
    this.#open?.();
    this.#gate = undefined;
    this.#open = undefined;
  }

  readonly verifier: Verifier = {
    appliesTo: () => this.withdrawAfter === undefined || this.seen.length < this.withdrawAfter,
    verify: async (key) => {
      const text = await textOf(key);
      this.seen.push(text);
      if (this.#gate !== undefined) await this.#gate;
      if (this.unreachable.has(text)) return 'unreachable';
      return this.accepted.has(text) ? 'ok' : 'rejected';
    },
  };
}

/** The in-memory spare control, also counting how many times the box listed the platform's keys. */
export class CountingSpareControl extends FakeSpareControl {
  listings = 0;

  override listAll(master: Lent): Promise<SpareListing> {
    this.listings += 1;
    return super.listAll(master);
  }
}
