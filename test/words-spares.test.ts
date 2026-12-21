// KBOX-69, KBOX-8 (revision 6): the words of the spare keys task, pinned in src/pure/words.ts and written again here from the spec as the oracle;
// KBOX-53 and KBOX-7: `add_spares {kind, keyref}` is a closed kind whose slot is the key.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseAction } from '../src/pure/actions.ts';
import type { Action } from '../src/pure/actions.ts';
import { actionDigest } from '../src/pure/challenge.ts';
import { slotOf } from '../src/pure/slots.ts';
import { renderPage } from '../src/pure/words.ts';

const BY_TOKEN = 'Asked for by the machine token ctl-1.';
const make = (platform: string): string =>
  `Make each spare at ${platform} the way you made this key, then paste them here. The box keeps them and uses one each time this key is replaced.`;
const ANTHROPIC_LINE = 'In the Console give each spare no expiry, the same workspace as this key, and a name that does not start with kbox_.';
const STRIPE_LINE =
  'Use Create restricted key, never Rotate key (that ends the key in use). Give each spare the same permissions and access policy. Stripe shows a live key once: paste each one as it is shown.';

const spares = (keyref: string): Action => {
  const parsed = parseAction({ kind: 'add_spares', keyref });
  assert.ok(parsed.ok, 'add_spares is a closed kind the parser takes');
  return parsed.value;
};
const page = (keyref: string, sparesHeld?: number) => renderPage(spares(keyref), { requester: { kind: 'token', label: 'ctl-1' }, ...(sparesHeld === undefined ? {} : { sparesHeld }) });

test('KBOX-53 KBOX-69 add_spares parses with exactly kind and keyref; another member or a bad keyref is refused', () => {
  assert.deepEqual(spares('anthropic/shop/APP_KEY'), { kind: 'add_spares', keyref: 'anthropic/shop/APP_KEY' });
  assert.equal(parseAction({ kind: 'add_spares', keyref: 'anthropic/shop/APP_KEY', count: 3 }).ok, false, 'no count: the values and their number are never signed');
  assert.equal(parseAction({ kind: 'add_spares', keyref: '' }).ok, false);
  assert.equal(parseAction({ kind: 'add_spares' }).ok, false);
});

test('KBOX-7 the add_spares slot is the key: one task per key, and another key has another slot and another digest', () => {
  assert.equal(slotOf(spares('anthropic/shop/APP_KEY')), 'add_spares:anthropic/shop/APP_KEY');
  assert.notEqual(slotOf(spares('anthropic/shop/APP_KEY')), slotOf({ kind: 'rotate_key', keyref: 'anthropic/shop/APP_KEY' }));
  assert.notDeepEqual(actionDigest(spares('anthropic/shop/APP_KEY')), actionDigest(spares('anthropic/shop/OTHER_KEY')));
});

test('KBOX-8 KBOX-69 the Anthropic spare page: its title, the make-each line, the Console line, then the requester', () => {
  const p = page('anthropic/shop/APP_KEY');
  assert.equal(p.title, 'Spare keys for anthropic/shop/APP_KEY');
  assert.deepEqual(p.lines, [make('anthropic'), ANTHROPIC_LINE, BY_TOKEN]);
});

test('KBOX-8 KBOX-69 the Stripe spare page: the make-each line and the Create restricted key line', () => {
  const p = page('stripe/shop/STRIPE_KEY');
  assert.equal(p.title, 'Spare keys for stripe/shop/STRIPE_KEY');
  assert.deepEqual(p.lines, [make('stripe'), STRIPE_LINE, BY_TOKEN]);
});

test('KBOX-8 KBOX-69 a platform with no spare guidance gets only the make-each line (no other platform\'s words)', () => {
  assert.deepEqual(page('pasteco/shop/KEY').lines, [make('pasteco'), BY_TOKEN]);
});

test('KBOX-8 KBOX-69 after a submit the page says how many spare keys the task holds; with none held it says nothing of it', () => {
  assert.deepEqual(page('anthropic/shop/APP_KEY', 3).lines, [make('anthropic'), ANTHROPIC_LINE, 'Held 3 spare keys. Paste more, or tap Finished.', BY_TOKEN]);
  assert.deepEqual(page('anthropic/shop/APP_KEY', 0).lines, [make('anthropic'), ANTHROPIC_LINE, BY_TOKEN]);
});

test('KBOX-8 KBOX-69 after a submit that left the task holding exactly one spare key the page says "Held 1 spare key." in the singular', () => {
  assert.deepEqual(page('anthropic/shop/APP_KEY', 1).lines, [make('anthropic'), ANTHROPIC_LINE, 'Held 1 spare key. Paste more, or tap Finished.', BY_TOKEN]);
});
