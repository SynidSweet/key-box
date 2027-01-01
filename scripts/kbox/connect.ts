// `kbox connect`: the pass is made here and written, then the box is asked to take its SHA-256 until the owner has opened the window
// for the label on the phone. A pass the box did not take is removed, unless its last answer was lost: then `status` decides.
import { hashToken, newToken } from '../../src/pure/tokens.ts';
import { systemRandom } from '../../src/shell/random.ts';
import { boxAt } from './box.ts';
import type { Deps } from './deps.ts';
import { keepEarlier } from './kept-list.ts';
import { loadPass, passPlace, removePass, savePass } from './pass-file.ts';
import type { PassPlace } from './pass-file.ts';
import { defaultLabel, exitOf, failureLine } from './words.ts';

const ASK_EVERY_MS = 5_000;
const ASK_FOR_MS = 15 * 60_000;

function discard(deps: Deps, place: PassPlace): void {
  const removed = removePass(place);
  if (!removed.ok) deps.err(`${removed.why}; remove it yourself.`);
}

/** Sets the key list of the box before aside and says where it is; false when it could not be moved. */
function keptEarlier(deps: Deps, place: PassPlace): boolean {
  const earlier = keepEarlier(place.dir, deps.now());
  if (!earlier.ok) deps.err(`${earlier.why}. It lists the keys of the box before: move it yourself before you run \`kbox status\`.`);
  else if (earlier.path !== undefined) deps.out(`The key list of the box before is kept in ${earlier.path}.`);
  return earlier.ok;
}

export async function connect(deps: Deps, origin: string, named: string | undefined): Promise<number> {
  const place = passPlace(deps.env);
  const held = loadPass(place);
  if (held.kind !== 'none') {
    deps.err(held.kind === 'pass' ? `This machine already has a pass in ${place.file}; it is not overwritten. Try \`kbox status\`, or delete the file to connect anew.` : `${held.why}; nothing was sent.`);
    return 1;
  }
  const label = named ?? defaultLabel(deps.hostname);
  const token = newToken(systemRandom);
  const saved = savePass(place, { origin, token });
  if (!saved.ok) {
    deps.err(`${saved.why}; nothing was sent.`);
    return 1;
  }
  const stopped = new AbortController();
  const unlisten = deps.onInterrupt(() => stopped.abort());
  try {
    const box = boxAt(origin, deps.send, token);
    const until = deps.now() + ASK_FOR_MS;
    let told = false;
    for (;;) {
      const reply = await box.enrol(hashToken(token), label);
      if (reply.kind === 'ok') {
        deps.out(`Connected as ${label}. The pass is in ${place.file}.`);
        return keptEarlier(deps, place) ? 0 : 1;
      }
      if (reply.kind !== 'not_sent' && exitOf(reply, true) === 3) {
        deps.err(`${reply.kind === 'lost' ? `The answer was lost (${reply.why})` : 'The box failed inside'}; the box may have taken the pass. Run \`kbox status\`: if the box does not accept the pass, delete ${place.file} and connect again.`);
        // The pass may be good, and `status` then writes a new list.
        keptEarlier(deps, place);
        return 3;
      }
      const waiting = reply.kind === 'refused' && reply.detail === 'no_window';
      if (!waiting || stopped.signal.aborted || deps.now() >= until) {
        discard(deps, place);
        deps.err(stopped.signal.aborted ? 'Stopped; this machine is not connected.' : waiting ? 'The window was not opened within 15 minutes; this machine is not connected. Run `kbox connect` again when you have the phone.' : failureLine(reply));
        return 1;
      }
      if (!told) {
        deps.out(`Now let this machine in, on the phone: open the Key box app, type ${label} as the machine's label and press "Let this machine enrol for ten minutes".`);
        deps.out('Waiting...');
        told = true;
      }
      await deps.sleep(ASK_EVERY_MS, stopped.signal);
      if (stopped.signal.aborted) {
        discard(deps, place);
        deps.err('Stopped; this machine is not connected.');
        return 1;
      }
    }
  } finally {
    unlisten();
  }
}
