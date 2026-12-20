// KBOX-74 and KBOX-48 (revision 6): the stolen-box runbook of the owner's checklist says that spare keys are keys, one sentence under "keys first".
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const checklist = readFileSync(new URL('../docs/setup-checklist.md', import.meta.url), 'utf8');
const SENTENCE = 'Spare keys are keys: on Anthropic archive every key the box held, inactive ones included; on Stripe expire every restricted key you made as a spare.';

/** The text of one heading's section, up to the next heading of the same level. */
function section(title: string): string {
  const start = checklist.indexOf(`## ${title}`);
  assert.ok(start >= 0, `a section titled ${title}`);
  const rest = checklist.slice(start + 3);
  const end = rest.search(/\n## /);
  return end < 0 ? rest : rest.slice(0, end);
}

test('KBOX-74 "If the box is stolen" carries the spare-keys sentence once, in the keys step and before the Tailscale step', () => {
  const text = section('If the box is stolen');
  assert.equal(text.split(SENTENCE).length - 1, 1, 'exactly once');
  const at = text.indexOf(SENTENCE);
  assert.ok(at > text.indexOf('2. **Each platform'), 'after the platform step opens');
  assert.ok(at < text.indexOf('3. **Tailscale admin console'), 'before the Tailscale step');
});

