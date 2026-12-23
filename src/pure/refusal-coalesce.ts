// KBOX-9: which refused proofs write an audit row. One row per key per minute; the refusals in between are counted and
// the count rides on the key's next row. Pure: the shell keeps the state and the clock.

/** Per key: the minute of its last written row and the refusals not written since. One entry per key, so the state is as small as the key set. */
export type CoalesceState = ReadonlyMap<string, { readonly minute: number; readonly suppressed: number }>;

export type Coalesced =
  | { readonly write: false; readonly next: CoalesceState }
  | { readonly write: true; readonly suppressed: number; readonly next: CoalesceState };

/** The minute of a time in ms: the time divided by 60 000, rounded down. */
export const minuteOf = (at: number): number => Math.floor(at / 60_000);

export function coalesce(state: CoalesceState, key: string, minute: number): Coalesced {
  const last = state.get(key);
  if (last !== undefined && last.minute === minute) {
    return { write: false, next: new Map(state).set(key, { minute, suppressed: last.suppressed + 1 }) };
  }
  return { write: true, suppressed: last?.suppressed ?? 0, next: new Map(state).set(key, { minute, suppressed: 0 }) };
}
