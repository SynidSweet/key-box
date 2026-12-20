// KBOX-31, KBOX-50, KBOX-51: the closed vocabulary revision 6 adds: five box notices, five rotation failure reasons, seven audit details,
// and the origin `spare` of a run.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { WriteRefused } from '../src/pure/errors.ts';
import { AUDIT_SCHEMAS, BOX_NOTICE_TEXTS, SPARE_NOTICES, SPARE_REASON_CODES, parseEventData, parseObject } from '../src/pure/schemas.ts';
import { createAuditLog } from '../src/shell/audit.ts';
import { openMetaDatabase } from '../src/shell/db.ts';
import { seededRandom, seedFor, tempDir } from './kit/index.ts';

const seed = seedFor(process.env);

const NOTICES: readonly (readonly [string, string])[] = [
  ['spare_dead', 'spare key stopped working'],
  ['spare_lost', 'spare key not kept'],
  ['spare_switched_on', 'spare key switched on outside the box'],
  ['spare_bind_undone', 'spare key could not be told apart'],
  ['spare_key_gone', 'spare key of an erased key'],
];

test('KBOX-31 each of the five spare notices is a box.notice with its code and its exact text, and the earlier texts stay', () => {
  for (const [code, text] of NOTICES) {
    assert.equal(SPARE_NOTICES[code as keyof typeof SPARE_NOTICES], text);
    assert.equal(parseEventData('box.notice', { code, text }).ok, true, code);
  }
  assert.deepEqual(Object.keys(SPARE_NOTICES).sort(), NOTICES.map(([code]) => code).sort());
  assert.equal(parseEventData('box.notice', { code: 'spare_dead', text: 'spare key stopped working!' }).ok, false, 'a text outside the closed list');
  for (const earlier of ['credential withheld', 'orphan key found', 'delivery unacknowledged', 'rotation skipped', 'grant suspended', 'approval interrupted', 'key deletion waiting']) {
    assert.ok((BOX_NOTICE_TEXTS as readonly string[]).includes(earlier), earlier);
  }
  assert.equal(new Set(BOX_NOTICE_TEXTS).size, BOX_NOTICE_TEXTS.length, 'no text twice');
});

test('KBOX-31 the five rotation.failed reason codes of a spare run are the closed list and each is a valid rotation.failed reason', () => {
  assert.deepEqual([...SPARE_REASON_CODES].sort(), ['master_refused', 'pool_exhausted', 'spare_moved', 'spare_unreachable', 'spares_failing']);
  for (const reason of SPARE_REASON_CODES) {
    const data = { run_id: 'run_1', keyref: 'anthropic/_/ADMIN', step: 'issuing', reason_code: reason, old_key_works: true };
    assert.equal(parseEventData('rotation.failed', data).ok, true, reason);
  }
});

const GOOD: Readonly<Record<string, Record<string, string | number | boolean>>> = {
  'spares.pasted': { paste_id: 'paste_1', held: 3, refused: 1 },
  'spare.state_set': { seq: 4, to: 'inactive', outcome: 'unreachable', outside: false },
  'spare.taken': { seq: 4, gen: 7, run_id: 'run_1' },
  'spare.dead': { seq: 4, code: 'verifier_rejected' },
  'spare.bound': { seq: 4 },
  'spare.unbound': { seq: 4 },
  'spare.proven': { seq: 4 },
};

test('KBOX-50 each of the seven spare audit actions has a closed detail: the stated one parses, a missing, extra, mistyped or out-of-set field is refused', () => {
  for (const [action, detail] of Object.entries(GOOD)) {
    const schema = AUDIT_SCHEMAS[action as keyof typeof AUDIT_SCHEMAS];
    assert.notEqual(schema, undefined, action);
    assert.equal(parseObject(schema, detail).ok, true, action);
    assert.equal(parseObject(schema, { ...detail, extra: 1 }).ok, false, `${action} extra field`);
    for (const field of Object.keys(detail)) {
      const without = Object.fromEntries(Object.entries(detail).filter(([name]) => name !== field));
      assert.equal(parseObject(schema, without).ok, false, `${action} missing ${field}`);
      assert.equal(parseObject(schema, { ...detail, [field]: typeof detail[field] === 'number' ? 'x y' : 1.5 }).ok, false, `${action} mistyped ${field}`);
    }
  }
  const state = AUDIT_SCHEMAS['spare.state_set'];
  for (const outcome of ['done', 'absent', 'refused', 'master_refused', 'unreachable']) assert.equal(parseObject(state, { ...GOOD['spare.state_set'], outcome }).ok, true, outcome);
  assert.equal(parseObject(state, { ...GOOD['spare.state_set'], outcome: 'active' }).ok, false);
  assert.equal(parseObject(state, { ...GOOD['spare.state_set'], to: 'archived' }).ok, false, 'the box never sets archived');
  assert.equal(parseObject(state, { ...GOOD['spare.state_set'], outside: 'yes' }).ok, false);
  assert.equal(parseObject(AUDIT_SCHEMAS['spare.taken'], { seq: 4, gen: 0, run_id: 'run_1' }).ok, false, 'a generation number starts at 1');
});

test('KBOX-50 KBOX-51 the audit log writes a spares.pasted row and a rotation.started row of origin spare, chains them, and refuses an origin outside the closed list', async (t) => {
  const db = openMetaDatabase(`${await tempDir(t)}/meta.db`, seededRandom(seed));
  t.after(() => db.close());
  const log = createAuditLog(db);
  log.append({ action: 'spares.pasted', subject: 'anthropic/_/ADMIN', at: 5, detail: GOOD['spares.pasted'] ?? {} });
  log.append({ action: 'rotation.started', subject: 'anthropic/_/ADMIN', at: 6, detail: { run_id: 'run_1', origin: 'spare', gen: 2 } });
  assert.throws(() => log.append({ action: 'rotation.started', subject: 'anthropic/_/ADMIN', at: 7, detail: { run_id: 'run_1', origin: 'spares', gen: 2 } }), WriteRefused);
  assert.throws(() => log.append({ action: 'spare.state_set', subject: 'anthropic/_/ADMIN', at: 8, detail: { seq: 1, to: 'inactive', outcome: 'done' } }), WriteRefused);
  assert.deepEqual(log.read(0).entries.map((e) => e.action), ['spares.pasted', 'rotation.started']);
  assert.deepEqual(log.verifyChain(), { ok: true, rows: 2 });
});
