// `kbox update`: the archive of one commit goes to the box with its version hash computed here too, and `--wait` follows the approval's
// events to its end. The box restarts during an install, so a poll that fails is asked again, never read as the outcome.
import { parseTar, releaseHashOf } from '../../src/pure/tar.ts';
import { titleOf } from '../../src/pure/words.ts';
import type { BoxEvent } from './answers.ts';
import type { Box, Failure } from './box.ts';
import type { Deps } from './deps.ts';
import { archive } from './git.ts';
import { clean, exitOf, failureLine } from './words.ts';

const RETRY_MS = 2_000;
/** The longest silence that can still be an install: 5 minutes of it at most, a start of the box, and room. */
const AWAY_MS = 20 * 60_000;

interface Verdict {
  readonly exit: 0 | 1;
  readonly line: string;
}

const INSTALLED: Verdict = { exit: 0, line: 'The update is installed.' };
const ROLLED_BACK: Verdict = { exit: 1, line: 'The update failed on the box and was rolled back: the box is back on the earlier version.' };

/** What an event of our approval means for the wait; undefined while it goes on. */
function verdictOf(event: Exclude<BoxEvent, { readonly kind: 'other' }>, opened: number): Verdict | undefined {
  switch (event.kind) {
    case 'opened':
      // The first is ours; a further one is another update taking the same approval.
      return opened > 1 ? { exit: 1, line: 'A newer update request replaced this one on the box.' } : undefined;
    case 'decided':
      return event.decision === 'approved' ? undefined : { exit: 1, line: `The update was ${event.decision === 'denied' ? 'denied on the phone' : 'not answered and expired'}; the box did not change.` };
    case 'update':
      return event.state === 'installed' ? INSTALLED : event.state === 'rolled_back' ? ROLLED_BACK : undefined;
    case 'executed':
      if (event.result === 'done') return INSTALLED;
      return event.reason === 'rolled_back' ? ROLLED_BACK : { exit: 1, line: `The box did not install the update: ${clean(event.reason)}.` };
  }
}

/** A failure that a restarting box gives, which passes by itself. */
const passing = (failure: Failure): boolean => failure.kind !== 'refused' || failure.code === 'unavailable' || failure.code === 'internal';

async function follow(deps: Deps, box: Box, approvalId: string, from: { readonly cursor: number; readonly epoch: string }): Promise<number> {
  let { cursor } = from;
  let opened = 0;
  let awaySince: number | undefined;
  for (;;) {
    const asked = deps.now();
    const reply = await box.events(cursor, from.epoch);
    if (reply.kind !== 'ok') {
      if (!passing(reply)) {
        deps.err(`The update was sent, but it cannot be followed any more. ${failureLine(reply)}`);
        return 3;
      }
      if (awaySince === undefined) deps.err('The box does not answer (it restarts during an install); asking again...');
      awaySince ??= asked;
      if (deps.now() - awaySince >= AWAY_MS) {
        deps.err('The box has not answered for 20 minutes, longer than an install takes. How the update ended is not known: look at the box\'s screen, and run `kbox status` when it answers.');
        return 3;
      }
      await deps.sleep(RETRY_MS);
      continue;
    }
    awaySince = undefined;
    for (const event of reply.value.events) {
      if (event.kind === 'other' || event.approvalId !== approvalId) continue;
      if (event.kind === 'opened') opened += 1;
      const verdict = verdictOf(event, opened);
      if (verdict !== undefined) {
        (verdict.exit === 0 ? deps.out : deps.err)(verdict.line);
        return verdict.exit;
      }
    }
    cursor = reply.value.cursor;
  }
}

export async function update(deps: Deps, box: Box, options: { readonly commit: string; readonly repo: string; readonly wait: boolean }): Promise<number> {
  const tar = archive(deps.env, options.repo, options.commit);
  if (!tar.ok) {
    deps.err(`${tar.why}; nothing was sent.`);
    return 1;
  }
  const parsed = parseTar(tar.value);
  if (!parsed.ok) {
    deps.err(`That commit cannot be a release (${parsed.code}); nothing was sent.`);
    return 1;
  }
  const hash = releaseHashOf(parsed.entries);

  // The cursor is read before the send, so no event of the new approval is missed.
  let from: { readonly cursor: number; readonly epoch: string } | undefined;
  if (options.wait) {
    const meta = await box.meta();
    if (meta.kind !== 'ok') {
      deps.err(`${failureLine(meta)} The update was not sent.`);
      return 1;
    }
    from = meta.value;
  }

  const sent = await box.update(tar.value, options.commit);
  if (sent.kind !== 'ok') {
    deps.err(failureLine(sent));
    return exitOf(sent, true);
  }
  if (sent.value.hash !== hash) {
    deps.err(`STOP: the box computed another version hash (${clean(sent.value.hash)}) than this machine (${hash}). An approval is open: deny it on the phone.`);
    return 1;
  }
  deps.out(`Sent. Version hash: ${hash}`);
  deps.out(`Approve it on the phone. The phone shows: ${titleOf({ kind: 'install_update', install: hash, commit: options.commit, base: hash })}`);
  return from === undefined ? 0 : follow(deps, box, sent.value.approvalId, from);
}
