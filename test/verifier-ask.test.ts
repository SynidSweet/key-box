// KBOX-58: the one module that asks a verifier (src/shell/verifier-ask.ts), and the KBOX-12 paste whose verifier throws before it returns a promise.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { test } from 'node:test';
import type { Verifier, VerifyTarget } from '../src/ports/issuer.ts';
import { askOnce, hintMember, masterFor, verifyTargetAt } from '../src/shell/verifier-ask.ts';
import { lent } from './kit/index.ts';
import { PASTE_PLATFORM, pasteValue, routesWorld } from './support/routes-world.ts';

const never: Verifier['verify'] = () => Promise.resolve('ok');
const key = lent(Buffer.from('fake-value', 'utf8'), 'k');
const target: VerifyTarget = { platform: 'p', at: {} };

test('KBOX-58 verifyTargetAt leaves hint out when undefined and adds the master only for a needsMaster verifier with one given', () => {
  const master = lent(Buffer.from('fake-master', 'utf8'), 'm');
  const plain: Verifier = { verify: never };
  const needing: Verifier = { verify: never, needsMaster: true };
  assert.deepEqual(hintMember(undefined), {});
  assert.deepEqual(hintMember('projects'), { hint: 'projects' });
  const noHint = verifyTargetAt(plain, { platform: 'p', at: {}, hint: undefined }, master);
  assert.equal('hint' in noHint, false, 'the hint member is absent, not undefined');
  assert.equal('master' in noHint, false, 'no master for a verifier that does not need one');
  assert.equal(verifyTargetAt(needing, { platform: 'p', at: {}, hint: 'projects' }, master).master, master);
  assert.equal(verifyTargetAt(needing, { platform: 'p', at: {}, hint: 'projects' }, master).hint, 'projects');
  assert.equal('master' in verifyTargetAt(needing, { platform: 'p', at: {}, hint: undefined }, undefined), false, 'no master given, none added');
  let called = 0;
  const choose = (): number => (called += 1);
  assert.equal(masterFor(plain, choose), undefined);
  assert.equal(called, 0, 'choose is not called for a verifier without needsMaster');
  assert.equal(masterFor(needing, choose), 1);
  assert.equal(called, 1);
});

test('KBOX-58 askOnce answers unreachable for a verifier that rejects and for one that throws synchronously, and passes ok and rejected through', async () => {
  const answering = (verify: Verifier['verify']): Verifier => ({ verify });
  assert.equal(await askOnce(answering(() => Promise.resolve('ok')), key, target), 'ok');
  assert.equal(await askOnce(answering(() => Promise.resolve('rejected')), key, target), 'rejected');
  assert.equal(await askOnce(answering(() => Promise.reject(new Error('down'))), key, target), 'unreachable');
  assert.equal(await askOnce(answering(() => { throw new Error('down'); }), key, target), 'unreachable');
});

test('KBOX-12 a paste whose verifier throws synchronously is answered as unreachable, the task stays open and nothing is stored', async (t) => {
  const w = await routesWorld(t, {
    source: (real) => ({
      ...real,
      platform: (id) => {
        const kit = real.platform(id);
        if (id !== PASTE_PLATFORM || kit === undefined) return kit;
        const verifier: Verifier = { verify: () => { throw new Error('thrown before a promise'); } };
        return { ...kit, verifier };
      },
    }),
  });
  const reply = await w.api('/api/keys', { json: { platform: PASTE_PLATFORM, name: 'ANTHROPIC_KEY', projects: ['shop'], scope: { items: ['admin'] } } });
  assert.equal(reply.status, 202, reply.body);
  const id = (reply.json() as { paste_task_id: string }).paste_task_id;
  const cookie = await w.view();
  const page = await w.call(`/p/${id}`, { cookie });
  w.accepted.add(pasteValue('a'.repeat(32)));
  const posted = await w.call(`/p/${id}`, { cookie, json: { value: pasteValue('a'.repeat(32)), proof: w.pasteProof(page.json() as Parameters<typeof w.pasteProof>[0]) } });
  assert.equal(posted.status, 422, posted.body);
  assert.match(posted.body, /verifier_unreachable/);
  const row = w.parts.db.prepare('SELECT status FROM paste_tasks WHERE paste_id = ?').get(id) as { status: string } | undefined;
  assert.equal(row?.status, 'pending', 'the task stays open');
  assert.equal(w.parts.meta.snapshot().keys.some((k) => k.keyref.endsWith('/ANTHROPIC_KEY') && k.status === 'works'), false, 'nothing is stored');
});

const SPREAD = /\?\s*\{\}\s*:\s*\{\s*hint\b/;

function sourcesUnder(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    return statSync(path).isDirectory() ? sourcesUnder(path) : path.endsWith('.ts') ? [path] : [];
  });
}

test('KBOX-58 no source file but verifier-ask.ts spreads an optional hint', () => {
  assert.ok(SPREAD.test('x === undefined ? {} : { hint }'), 'positive control: the scanner finds the spread');
  const root = join(import.meta.dirname, '..', 'src');
  const found = sourcesUnder(root).filter((f) => SPREAD.test(readFileSync(f, 'utf8'))).map((f) => relative(root, f));
  assert.deepEqual(found, ['shell/verifier-ask.ts']);
});
