// The verbs that are one call: status, add-key, propose (grant included).
import { pagesOrigin } from '../../src/pure/box-origins.ts';
import type { Action } from '../../src/pure/actions.ts';
import { titleOf } from '../../src/pure/words.ts';
import type { AddedKey } from './answers.ts';
import type { Box } from './box.ts';
import type { Deps } from './deps.ts';
import { clean, exitOf, failureLine, statusLines } from './words.ts';

export async function status(deps: Deps, box: Box, json: boolean): Promise<number> {
  const meta = await box.meta();
  if (meta.kind !== 'ok') {
    deps.err(failureLine(meta));
    return 1;
  }
  const facts = await box.facts();
  // A box that has measured nothing yet has no facts file.
  const none = facts.kind === 'refused' && facts.code === 'not_found';
  if (facts.kind !== 'ok' && !none) {
    deps.err(failureLine(facts));
    return 1;
  }
  const over = facts.kind === 'ok' ? facts.value.over : null;
  const { release, machines, keys, waiting } = meta.value;
  if (json) {
    deps.out(
      JSON.stringify({
        release,
        machines,
        keys: keys.map((k) => ({ keyref: k.keyref, class: k.class, status: k.status, next_change_at: k.nextChangeAt })),
        waiting: waiting.map((w) => ({ title: w.title, expires_at: w.expiresAt })),
        bench_over: over,
      }),
    );
  } else for (const line of statusLines(meta.value, over)) deps.out(line);
  return 0;
}

/** What the owner does next. A paste has no link in the phone app, so its page's address is given. */
function nextOf(key: AddedKey, origin: string): string {
  const name = `${clean(key.keyref)} (${clean(key.class)})`;
  switch (key.kind) {
    case 'made':
      return `Made: ${name}, ${clean(key.status)}. Nothing to do on the phone.`;
    case 'approve':
      return `${name} waits for you: open the Key box app on the phone and approve it.`;
    case 'paste':
      return `${name} waits for you: on the phone, open the Key box app, then open ${pagesOrigin(new URL(origin).hostname)}/paste.html#${key.pasteId} and paste the key there.`;
  }
}

export async function addKey(deps: Deps, box: Box, origin: string, body: object & { readonly label?: string }): Promise<number> {
  const reply = await box.addKey(body);
  if (reply.kind !== 'ok') {
    deps.err(failureLine(reply));
    return exitOf(reply, true);
  }
  deps.out(nextOf(reply.value, origin));
  // The box grants the machine itself for a key it makes; a pasted key gets no grant from the request.
  if (reply.value.kind === 'paste' && body.label !== undefined) deps.out(`After pasting, let ${body.label} use it: kbox grant ${clean(reply.value.keyref)} ${body.label}`);
  return 0;
}

export async function propose(deps: Deps, box: Box, action: Action): Promise<number> {
  const reply = await box.propose(action);
  if (reply.kind !== 'ok') {
    deps.err(failureLine(reply));
    return exitOf(reply, true);
  }
  deps.out(`Asked. Approve it on the phone. The phone shows: ${titleOf(action)}`);
  return 0;
}
