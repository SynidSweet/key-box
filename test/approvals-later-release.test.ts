// KBOX-7, KBOX-8, KBOX-6: a release that is rolled back can leave requests its successor cannot read, a new kind or a new member of a known one.
// The phone's list must still open: the update that repairs the box is approved on it.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { approveWorld } from './support/approve-world.ts';
import type { World } from './support/approve-world.ts';

/** Two requests, the first of them as a later release would have written it. */
async function afterRollback(t: Parameters<typeof approveWorld>[0], later: (action: Record<string, unknown>) => { kind: string; action: object }): Promise<{ w: World; db: World['parts']['db']; old: string; kept: string }> {
  const w = await approveWorld(t);
  const { db } = w.parts;
  const ask = (label: string, n: number): string => {
    const opened = w.propose({ kind: 'enrol', label, token_sha256: String(n).repeat(64), address: `198.51.100.${n}` }, 'box');
    assert.ok(opened);
    return opened.approval_id;
  };
  const [old, kept] = [ask('laptop', 1), ask('desk', 2)];
  const row = db.prepare('SELECT action_json FROM approvals WHERE approval_id = ?').get(old) as { action_json: string };
  const changed = later(JSON.parse(row.action_json) as Record<string, unknown>);
  db.prepare('UPDATE approvals SET kind = ?, title = ?, action_json = ? WHERE approval_id = ?').run(changed.kind, 'Set the daily ceiling of laptop', JSON.stringify(changed.action), old);
  return { w, db, old, kept };
}

for (const [name, later] of [
  ['of a kind it does not know', () => ({ kind: 'set_ceiling', action: { kind: 'set_ceiling', label: 'laptop', tell_sek: 50 } })],
  ['with a member it does not know', (action: Record<string, unknown>) => ({ kind: String(action['kind']), action: { ...action, until: 5 } })],
] as const) {
  test(`KBOX-7 a request ${name} does not close the phone's list: the others are shown and can be approved, and this one is named without buttons`, async (t) => {
    const { w, kept } = await afterRollback(t, later);
    const reply = await w.call('/app/queue', { cookie: await w.view() });
    assert.equal(reply.status, 200, reply.body);
    const answer = reply.json() as { approvals: { approval_id: string }[]; unreadable?: unknown };
    assert.deepEqual(answer.approvals.map((a) => a.approval_id), [kept]);
    assert.deepEqual(answer.unreadable, [{ title: 'Set the daily ceiling of laptop' }]);
    const item = (await w.queue())[0];
    assert.ok(item);
    assert.equal((await w.decide(item.approval_id, 'deny', w.proofFor(item, undefined, undefined, 'deny'))).status, 200);
  });
}

test('KBOX-7 a request it cannot read is never decided, and runs out at its time like any other', async (t) => {
  const { w, db, old } = await afterRollback(t, () => ({ kind: 'set_ceiling', action: { kind: 'set_ceiling' } }));
  const status = (): unknown => (db.prepare('SELECT status FROM approvals WHERE approval_id = ?').get(old) as { status: string }).status;
  const other = (await w.queue())[0];
  assert.ok(other);
  assert.notEqual((await w.decide(old, 'approve', w.proofFor({ ...other, approval_id: old }))).status, 200);
  assert.equal(status(), 'pending');
  w.clock.advance(31 * 24 * 60 * 60_000);
  await w.queue();
  assert.equal(status(), 'expired');
});

test('KBOX-7 the list says nothing of unreadable requests when there are none', async (t) => {
  const w = await approveWorld(t);
  const reply = await w.call('/app/queue', { cookie: await w.view() });
  assert.deepEqual(Object.keys(reply.json() as object).sort(), ['approvals', 'phrase']);
});
