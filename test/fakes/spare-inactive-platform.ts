// KBOX-72 (revision 6, unit spare-inactive): the platform side of the settle job. A spare control whose status calls can be held (they arrive and
// never answer until released), and a verifier that answers as the platform would: a value works while the platform key it belongs to is
// `active`. A value can belong to a key other than the one its spare is bound to (a wrong binding), which is how a test makes the verifier
// still accept after the box set the bound id inactive. Values are synthetic: nothing here talks to a real platform.
import type { SpareStatusOutcome, Verifier } from '../../src/ports/issuer.ts';
import type { Lent } from '../../src/ports/types.ts';
import { FakeSpareControl } from './anthropic-keys-admin.ts';

const textOf = (key: Lent): Promise<string> => key.use((bytes) => Promise.resolve(Buffer.from(bytes).toString('utf8')));

/** The in-memory spare control; `hold()` makes every later `setStatus` wait, after it is recorded in `arrived`, until `release()`. */
export class SettleControl extends FakeSpareControl {
  /** Every `setStatus` call as it arrived, answered or not. */
  readonly arrived: { readonly id: string; readonly to: 'active' | 'inactive' }[] = [];
  #gate: Promise<void> | undefined;
  #open: (() => void) | undefined;
  /** Every `listAll` made. */
  listings = 0;
  /** Per platform key id, the numbers (1 = its first call) of the `setStatus` calls that throw, standing for the master's read failing inside `Lent.use`. */
  readonly #throwing = new Map<string, Set<number>>();
  readonly #count = new Map<string, number>();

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

  /** The `nth` calls of `setStatus` for `id` (counted from 1, over every call for it) throw instead of answering; nothing changes at the platform. */
  throwOn(id: string, ...nth: number[]): void {
    this.#throwing.set(id, new Set([...(this.#throwing.get(id) ?? []), ...nth]));
  }

  override async setStatus(id: string, to: 'active' | 'inactive', master: Lent): Promise<SpareStatusOutcome> {
    this.arrived.push({ id, to });
    const n = (this.#count.get(id) ?? 0) + 1;
    this.#count.set(id, n);
    if (this.#gate !== undefined) await this.#gate;
    if (this.#throwing.get(id)?.has(n) === true) throw new Error('the master store failed');
    return super.setStatus(id, to, master);
  }

  override listAll(master: Lent): ReturnType<FakeSpareControl['listAll']> {
    this.listings += 1;
    return super.listAll(master);
  }
}

export type Verdict = 'ok' | 'rejected' | 'unreachable';
/** One scripted answer: a verdict; `throw` (the verifier throws, as one whose master read fails does); or work done while the ask is made, then its verdict. */
export type Told = Verdict | 'throw' | (() => Verdict);

/** A value works while the platform key it belongs to is `active` in `control`; a value no key owns is rejected. `script` answers first, one per call. */
export class PlatformVerifier {
  /** Value text to the id of the platform key that value is. */
  readonly owner = new Map<string, string>();
  /** Answers given before the honest one, one per call in order, whatever the value. */
  readonly script: Told[] = [];
  /** Every value it was asked about, in order. */
  readonly seen: string[] = [];
  /** false: no verifier applies to the key any more (KBOX-58: `appliesTo` answers false). */
  applies = true;
  readonly #control: FakeSpareControl;

  constructor(control: FakeSpareControl) {
    this.#control = control;
  }

  readonly verifier: Verifier = {
    appliesTo: () => this.applies,
    verify: async (key) => {
      const text = await textOf(key);
      this.seen.push(text);
      const told = this.script.shift();
      if (told === 'throw') throw new Error('the verifier failed');
      if (typeof told === 'function') return told();
      if (told !== undefined) return told;
      const id = this.owner.get(text);
      return id !== undefined && this.#control.keys.get(id)?.status === 'active' ? 'ok' : 'rejected';
    },
  };
}
