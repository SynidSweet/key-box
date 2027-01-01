// The verbs that are one call: status, add-key, propose (grant included); and `keys`, which prints what `status` kept.
import type { Action } from '../../src/pure/actions.ts';
import { titleOf } from '../../src/pure/words.ts';
import type { AddedKey } from './answers.ts';
import type { Box } from './box.ts';
import type { Deps } from './deps.ts';
import { keptOf, loadKept, saveKept } from './kept-list.ts';
import { passPlace } from './pass-file.ts';
import { clean, exitOf, failureLine, keptLines, statusLines } from './words.ts';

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
  const saved = saveKept(passPlace(deps.env).dir, keptOf(meta.value, deps.now()));
  if (!saved.ok) {
    deps.err(`The key list for \`kbox keys\` (keys.json) was not kept: ${saved.why}.`);
    return 1;
  }
  return 0;
}

export function keys(deps: Deps): number {
  const kept = loadKept(passPlace(deps.env).dir);
  if (kept.kind !== 'list') {
    deps.err(kept.kind === 'none' ? 'No key list is kept here yet: run `kbox status` while the box can be reached.' : `${kept.why}.`);
    return 1;
  }
  for (const line of keptLines(kept.list)) deps.out(line);
  return 0;
}

/** What the owner does next. */
function nextOf(key: AddedKey): string {
  const name = `${clean(key.keyref)} (${clean(key.class)})`;
  switch (key.kind) {
    case 'made':
      return `Made: ${name}, ${clean(key.status)}. Nothing to do on the phone.`;
    case 'approve':
      return `${name} waits for you: open the Key box app on the phone and approve it.`;
    case 'paste':
      return `${name} waits for you. Open the Key box app on your phone: it waits there to be pasted.`;
  }
}

export async function addKey(deps: Deps, box: Box, body: object): Promise<number> {
  const reply = await box.addKey(body);
  if (reply.kind !== 'ok') {
    deps.err(failureLine(reply));
    return exitOf(reply, true);
  }
  deps.out(nextOf(reply.value));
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
