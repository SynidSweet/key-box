// KBOX-55 (revision 9): what the run does with the answer of the box key's JWKS upload, as `afterProof` does with a proof's. Pure: the
// answer and the time give the next move. A refused, untrusted or unreachable upload is retried with the KBOX-17 backoff until
// opened_at + lead / 2, then the run fails with the answer's own code; a configuration no retry can fix fails at once.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkProperty, seedFor } from './kit/index.ts';
import { afterPublish, retryDelayMs } from '../src/pure/rotation-machine.ts';

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const LEAD = 24 * HOUR;
const OPENED = 1000;
/** KBOX-55 revision 9: the publish is retried until `opened_at` + half the lead. */
const DEADLINE = OPENED + LEAD / 2;
const at = (now: number, attempt = 0) => ({ now, openedAt: OPENED, leadMs: LEAD, attempt });

const RETRIED = [
  ['refused', 'publish_refused'],
  ['untrusted', 'publish_untrusted'],
  ['unreachable', 'publish_unreachable'],
] as const;

test('KBOX-55 an upload Google answered ok goes on, at any time, even past the deadline', () => {
  for (const now of [0, OPENED, DEADLINE - 1, DEADLINE, DEADLINE + 1, 5 * LEAD]) assert.deepEqual(afterPublish('ok', at(now, 7)), { then: 'continue' }, String(now));
});

test('KBOX-55 an audience of the wrong form and a missing configuration fail the run at once, with their own code, at any time', () => {
  for (const now of [0, OPENED, DEADLINE - 1, DEADLINE, 5 * LEAD]) {
    assert.deepEqual(afterPublish('audience_form', at(now)), { then: 'fail', code: 'audience_form' }, String(now));
    assert.deepEqual(afterPublish('publish_unconfigured', at(now)), { then: 'fail', code: 'publish_unconfigured' }, String(now));
  }
});

for (const [verdict, code] of RETRIED) {
  test(`KBOX-55 KBOX-17 a ${verdict} upload one millisecond before opened_at + lead/2 is retried with the backoff, capped to the deadline; at it and after, the run fails ${code}`, () => {
    assert.deepEqual(afterPublish(verdict, at(OPENED)), { then: 'retry', inMs: MINUTE, code });
    assert.deepEqual(afterPublish(verdict, at(OPENED + HOUR, 3)), { then: 'retry', inMs: retryDelayMs(3), code });
    assert.equal(retryDelayMs(3), 8 * MINUTE, 'the oracle: 1 minute, doubling');
    assert.deepEqual(afterPublish(verdict, at(DEADLINE - 1, 9)), { then: 'retry', inMs: 1, code }, 'the last retry lands on the deadline, not an hour after it');
    assert.deepEqual(afterPublish(verdict, at(DEADLINE)), { then: 'fail', code });
    assert.deepEqual(afterPublish(verdict, at(DEADLINE + 1)), { then: 'fail', code });
  });
}

test('KBOX-55 property: a retried answer waits within the backoff and never past the deadline; at or after the deadline the code names the answer', () => {
  const seed = seedFor(process.env);
  checkProperty(seed, 300, (rng) => {
    const openedAt = rng.int(1_000_000);
    const leadMs = 2 * (1 + rng.int(LEAD));
    const now = openedAt + rng.int(2 * leadMs);
    const attempt = rng.int(30);
    const [verdict, code] = RETRIED[rng.int(RETRIED.length)] ?? RETRIED[0];
    const next = afterPublish(verdict, { now, openedAt, leadMs, attempt });
    const deadline = openedAt + leadMs / 2;
    if (now >= deadline) {
      assert.deepEqual(next, { then: 'fail', code });
      return;
    }
    assert.equal(next.then, 'retry');
    if (next.then !== 'retry') return;
    assert.equal(next.code, code);
    assert.ok(next.inMs >= 1 && next.inMs <= retryDelayMs(attempt));
    assert.ok(now + next.inMs <= deadline);
  });
});
