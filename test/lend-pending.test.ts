// KBOX-14 as amended in revision 8: the relay's response scanner also looks for every `pending` generation, so a value pushed at step 6 of
// KBOX-51 is watched from step 4 (its row written), not from promote. Lending still reads the current generation only.
// The rotation store's view is the `generations` seam (as in lend-grace.test.ts): the statuses a run held between steps 6 and 9 leaves.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { GenStatus } from '../src/shell/rotation-store.ts';
import { hashToken } from '../src/pure/tokens.ts';
import { bytesOf } from './kit/index.ts';
import { lendWorld } from './support/lend-world.ts';
import type { LendWorld } from './support/lend-world.ts';

const KEY = 'pendkey001';
const CURRENT = 'CurrentValueOnlyCoreHolds0123456789abcd';
const NEXT = 'PendingValueOnlyCoreHolds0123456789abcd';

/** Gen 1 current, gen 2 stored with the status the test sets (it changes while the world lives, as a run does). */
async function world(t: TestContext): Promise<{ readonly w: LendWorld; readonly pass: string; readonly setStatus: (s: GenStatus) => void }> {
  let status: GenStatus = 'pending';
  const w = await lendWorld(t, undefined, {
    generations: (keyref) => (keyref === KEY ? [{ gen: 1, status: 'current' }, { gen: 2, status }] : []),
  });
  w.addKey({ keyref: KEY, value: Buffer.from(CURRENT), gen: 1, grants: ['laptop'] });
  w.core.vault.put(KEY, 2, Buffer.from(NEXT));
  return { w, pass: w.enrol('laptop'), setStatus: (s) => void (status = s) };
}

async function cut(w: LendWorld, pass: string, value: string): Promise<boolean> {
  const opened = await w.client.scan({ op: 'scan', token_hash: hashToken(pass), keyref: KEY });
  assert.ok(opened.ok);
  try {
    const step = await opened.session.feed(Buffer.from(`{"echo":"${value}"}`));
    return step.kind === 'hit' || (await opened.session.end()).kind === 'hit';
  } finally {
    opened.session.close();
  }
}

test('KBOX-14 a pending generation (pushed, not yet promoted) is held back like the current one', async (t) => {
  const { w, pass } = await world(t);
  assert.equal(await cut(w, pass, NEXT), true, 'the pending value is watched');
  assert.equal(await cut(w, pass, CURRENT), true, 'the current value still is');
});

test('KBOX-14 after a failure the same value, now grace, is still held back; a failed one never was', async (t) => {
  const { w, pass, setStatus } = await world(t);
  setStatus('grace');
  assert.equal(await cut(w, pass, NEXT), true);
  setStatus('failed');
  assert.equal(await cut(w, pass, NEXT), false, 'control: a generation that never went live is not scanned');
});

test('KBOX-14 lending reads the current generation throughout: a pending value is watched and never lent', async (t) => {
  const { w, pass, setStatus } = await world(t);
  for (const status of ['pending', 'grace'] as const) {
    setStatus(status);
    const answer = await w.client.lend({ op: 'lend', token_hash: hashToken(pass), keyref: KEY, rule_id: 'models-list' });
    assert.ok(answer.ok);
    assert.equal(Buffer.from(await bytesOf(answer.value)).toString(), CURRENT, `lent value while gen 2 is ${status}`);
  }
});
