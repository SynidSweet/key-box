// The real clock and timers: the one place that reads the time or sets a timer.
import type { Clock, Scheduler } from '../ports/clock.ts';

export const systemClock: Clock = { now: () => Date.now() };

/** What a steady clock is made from: a wall clock read once, and a monotonic count of ms a wall-clock step does not move. */
export interface SteadySource {
  readonly wall: Clock;
  readonly elapsed: () => number;
}

/** KBOX-6: the wall time read once at creation, advanced from then on by the monotonic clock alone, in whole milliseconds
 * (a fractional bound reaching `spawnSync` throws), so it never answers less than before. */
export function steadyClock(source: SteadySource = { wall: systemClock, elapsed: () => performance.now() }): Clock {
  const base = source.wall.now();
  const start = source.elapsed();
  return { now: () => Math.floor(base + (source.elapsed() - start)) };
}

export const systemScheduler: Scheduler = {
  after(ms: number, fn: () => void): () => void {
    const timer = setTimeout(fn, ms);
    return () => clearTimeout(timer);
  },
};
