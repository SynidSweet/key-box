// KBOX-9: `proof.refused` rows are coalesced per purpose and code, per minute of the box's clock (Revision 10).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { seededRandom } from './kit/index.ts';
import { DOMAIN, WORDLIST, approveWorld, challenges, wire, RP as WORLD_RP } from './support/approve-world.ts';
import type { World } from './support/approve-world.ts';
import type { NoncePurpose } from '../src/pure/challenge.ts';
import { viewChallenge } from '../src/pure/challenge.ts';
import { coalesce } from '../src/pure/refusal-coalesce.ts';
import type { CoalesceState } from '../src/pure/refusal-coalesce.ts';
import { createApprovers } from '../src/shell/approvers.ts';
import type { ProofBytes } from '../src/shell/approvers.ts';

const MINUTE = 60_000;
const VIEW = { kind: 'view' } as const;
const REGISTER = { kind: 'register' } as const;

/** A proof whose nonce has the wrong size: refused as `nonce_foreign` before anything else is looked at. */
const junk = (): ProofBytes => ({ nonce: new Uint8Array(1), credentialId: new Uint8Array(4), authenticatorData: new Uint8Array(), clientDataJSON: new Uint8Array(), signature: new Uint8Array(), deviceSignature: new Uint8Array() });
const refuse = (w: World, purpose: NoncePurpose = VIEW): void => void w.core.approvers.check(purpose, viewChallenge, junk());
const rows = (w: World): { at: number; detail: Record<string, unknown> }[] => w.parts.audit.read(0).entries.filter((e) => e.action === 'proof.refused').map((e) => ({ at: e.at, detail: e.detail }));

test('KBOX-9 ten refusals of one purpose and code within a minute write one row, at the first', async (t) => {
  const w = await approveWorld(t);
  const first = w.clock.now();
  for (let i = 0; i < 10; i += 1) {
    refuse(w);
    w.clock.advance(1_000);
  }
  assert.deepEqual(rows(w), [{ at: first, detail: { purpose: 'view', code: 'nonce_foreign' } }]);
});

test('KBOX-9 the next refusal of that purpose and code in a later minute writes its row at once with suppressed 9', async (t) => {
  const w = await approveWorld(t);
  for (let i = 0; i < 10; i += 1) refuse(w);
  w.clock.advance(MINUTE);
  refuse(w);
  const written = rows(w);
  assert.equal(written.length, 2);
  assert.deepEqual(written[1]?.detail, { purpose: 'view', code: 'nonce_foreign', suppressed: 9 });
  w.clock.advance(MINUTE);
  refuse(w);
  assert.deepEqual(rows(w)[2]?.detail, { purpose: 'view', code: 'nonce_foreign' }, 'the count restarts at the row: nothing suppressed since');
});

test('KBOX-9 two codes, or two purposes, in one minute each write their own first row', async (t) => {
  const w = await approveWorld(t);
  refuse(w);
  refuse(w, REGISTER);
  const n = await w.nonce('view');
  const spent: ProofBytes = { ...junk(), nonce: n };
  w.core.approvers.check(VIEW, viewChallenge, spent);
  w.core.approvers.check(VIEW, viewChallenge, spent);
  assert.deepEqual(rows(w).map((r) => `${String(r.detail['purpose'])}/${String(r.detail['code'])}`), ['view/nonce_foreign', 'register/nonce_foreign', 'view/unknown_approver', 'view/nonce_used']);
});

test('KBOX-9 a refusal in a later minute after a lone refusal writes its row without suppressed', async (t) => {
  const w = await approveWorld(t);
  refuse(w);
  w.clock.advance(MINUTE);
  refuse(w);
  assert.deepEqual(rows(w).map((r) => r.detail), [{ purpose: 'view', code: 'nonce_foreign' }, { purpose: 'view', code: 'nonce_foreign' }]);
});

test('KBOX-9 a count pending when the approvers are built again is lost: the new approvers\' first refusal writes its row without suppressed', async (t) => {
  const w = await approveWorld(t);
  for (let i = 0; i < 5; i += 1) refuse(w);
  const again = createApprovers({ store: w.priv, trust: w.trust, push: w.push, audit: w.parts.audit, clock: w.clock, random: seededRandom(778), domain: DOMAIN, wordlist: WORDLIST });
  w.clock.advance(MINUTE);
  again.check(VIEW, viewChallenge, junk());
  const written = rows(w);
  assert.equal(written.length, 2);
  assert.deepEqual(written[1]?.detail, { purpose: 'view', code: 'nonce_foreign' });
});

test('KBOX-9 core\'s approvers coalesce: two refusals of one purpose and code in a minute through the approval routes leave one row', async (t) => {
  const w = await approveWorld(t);
  const n = await w.nonce('view');
  const send = async (): Promise<number> => (await w.call('/app/view', { json: { proof: wire(n, w.owner.prove(challenges.view(n), WORLD_RP)) } })).status;
  assert.equal(await send(), 200);
  assert.equal(await send(), 403);
  assert.equal(await send(), 403);
  assert.deepEqual(rows(w).map((r) => r.detail), [{ purpose: 'view', code: 'nonce_used' }]);
});

test('KBOX-9 the coalescing step is pure: same state, key and minute give the same answer', () => {
  const state: CoalesceState = new Map([['view/x', { minute: 5, suppressed: 2 }]]);
  const before = JSON.stringify([...state]);
  const a = coalesce(state, 'view/x', 6);
  const b = coalesce(state, 'view/x', 6);
  assert.deepEqual(a, b);
  assert.equal(a.write && a.suppressed, 2);
  assert.equal(JSON.stringify([...state]), before, 'the given state is not changed');
  const same = coalesce(state, 'view/x', 5);
  assert.equal(same.write, false);
  assert.equal(same.next.get('view/x')?.suppressed, 3, 'one more suppressed in the same minute');
  const first = coalesce(new Map(), 'k', 0);
  assert.deepEqual(first.write && first.suppressed, 0);
  assert.equal(first.next.get('k')?.suppressed, 0);
});
