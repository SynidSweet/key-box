// Registering this phone as an approver (KBOX-49, KBOX-20): the words, then a new passkey and device key proven over the
// registration challenge, with a push subscription when the phone offers one.
import { NoAnswer, adopt, byId, call, dropNext, markNext, nextApprover, nonce, notifier, prove, pushSubscription, registerApprover, viewChallenge } from './webauthn-client.js';

/** The box asks root, which takes at most 155 s (`src/shell/trust-installer.ts`): after that a registration it has not taken, it never will. */
const TAKEN_WITHIN_MS = 160_000;
/** What the box takes as a phrase (`src/shell/approvers.ts`). */
const PHRASE = /^[\x20-\x7e]{1,64}$/;
/** A proof older than this may have met an old nonce, which the box refuses in the same words as keys it does not know. */
const PROOF_FRESH_MS = 5 * 60_000;

const JOIN = '/recover/register';
const LOST = 'The answer was lost on the way, and the box may have taken this phone. Check that Tailscale is on, wait half a minute, then press the button again: it asks the box first.';
/** What the box's refusal of the words means, by its code; its own message speaks of tokens. */
const REFUSED = new Map([
  ['root_refused', 'The box did not accept these twelve words. Compare them with its screen one by one, and press the button again. If they are right, they have been used or have run out: restart the box, and take the new ones.'],
  ['code_refused', 'The box did not accept these words. Compare them with the other phone one by one. They work once and for ten minutes.'],
]);
const JOIN_LOST = 'The answer was lost on the way. If the other phone shows a request, deny it: this phone could not show you the words to compare. Then start again with new words.';

/** One registration at a time: the two buttons of the recovery page would take each other's keys. */
let running = false;
/** The prompt for an earlier try's passkey has failed once after the box could last have taken it. */
let declined = false;

/**
 * Whether the box knows these keys. Only its refusal of their proof is a no; no answer, or a box in trouble, is thrown on.
 * @param {import('./webauthn-client.js').StoredApprover} keys
 */
async function known(keys) {
  const began = Date.now();
  const n = await nonce('view');
  const proof = await prove(n, await viewChallenge(n), keys);
  return call('/app/view', { proof }).then(
    () => true,
    (/** @type {unknown} */ error) => {
      if (!(error instanceof Error && 'status' in error && error.status === 403)) throw error;
      if (Date.now() - began > PROOF_FRESH_MS) throw new Error('That took too long. Press the button again.', { cause: error });
      return false;
    },
  );
}

/**
 * Settles an earlier registration without a certain answer. Gives the words to show when this press ends here, and undefined when the phone is to
 * register anew. @param {string} path @param {string} done
 */
async function settled(path, done) {
  const next = await nextApprover();
  if (next?.open === undefined) return undefined;
  const now = Date.now();
  // The phone's clock was set back: the wait starts now, or it would never end.
  const open = { path: next.open.path, at: Math.min(next.open.at, now) };
  if (open.at !== next.open.at) await markNext(next, open);
  const left = Math.ceil((open.at + TAKEN_WITHIN_MS - now) / 1000);
  try {
    if (await known(next)) {
      await adopt(next);
      return open.path === path && path !== JOIN ? done : 'This phone already approves for the box: the earlier try went through.';
    }
  } catch (error) {
    // The box did not speak: this phone's own prompt failed, perhaps because that passkey is gone. Twice, and it is not asked for again.
    if (left > 0 || error instanceof NoAnswer || (error instanceof Error && ('status' in error || error.cause !== undefined))) throw error;
    declined = !declined;
    return declined ? 'The passkey of the earlier try was not used. Press the button once more to try it again; if that fails too, this phone starts anew.' : undefined;
  }
  return left > 0 ? `The box does not know this phone yet. Press the button again in ${left} second${left === 1 ? '' : 's'}.` : undefined;
}

/**
 * Sends a registration. The box's yes makes the new keys the phone's own, its refusal (4xx) drops them, and anything else leaves them open for the
 * next press. A phone that joins is only waiting after a yes: its keys stay open, and it offers them if it has no others.
 * @param {string} path @param {import('./webauthn-client.js').StoredApprover} next @param {object} body @returns {Promise<unknown>}
 */
async function send(path, next, body) {
  await markNext(next, { path, at: Date.now() });
  const answer = await call(path, body).catch(async (/** @type {unknown} */ error) => {
    if (error instanceof NoAnswer) throw new Error(path === JOIN ? JOIN_LOST : LOST, { cause: error });
    if (error instanceof Error && 'status' in error && typeof error.status === 'number' && error.status < 500) await dropNext();
    const words = error instanceof Error && 'code' in error ? REFUSED.get(String(error.code)) : undefined;
    throw words === undefined ? error : new Error(words, { cause: error });
  });
  if (path !== JOIN) await adopt(next);
  return answer;
}

/**
 * Registers this phone at one of the box's registration routes. Every failure is shown on the page.
 * @param {'/setup' | '/recover' | '/recover/register'} path @param {string} button @param {string} done
 */
export async function register(path, button, done) {
  if (running) return;
  running = true;
  const go = byId(button);
  go.disabled = true;
  try {
    const words = await settled(path, done);
    if (words !== undefined) return notifier.say(words);
    const code = byId('code').value.trim().toLowerCase().split(/\s+/).join(' ');
    const phrase = byId('phrase').value;
    if (!PHRASE.test(phrase)) return notifier.say('Write a short phrase of your own with the letters a to z, without å, ä or ö.');
    notifier.say('Waiting for the passkey…');
    const { approver, proof, next } = await registerApprover(await nonce('register'));
    /** @type {{ endpoint: string, p256dh: string, auth: string } | undefined} */
    let subscription;
    try {
      subscription = await pushSubscription();
    } catch (error) {
      notifier.say(`Notifications are off on this phone (${error instanceof Error ? error.message : 'refused'}); open the app to see what waits.`);
    }
    const answer = await send(path, next, { code, approver, proof, phrase, ...(subscription === undefined ? {} : { subscription }) });
    const quiet = typeof answer === 'object' && answer !== null && 'notifications' in answer && answer.notifications === 'refused' ? " Notifications are off: the box does not know this phone's notification service. Open the app to see what waits." : '';
    // Adding a phone (spec revision 4): the box holds this phone as pending and names it by a fingerprint the approving phone shows too.
    const fingerprint = typeof answer === 'object' && answer !== null && 'fingerprint' in answer && typeof answer.fingerprint === 'string' ? answer.fingerprint : undefined;
    notifier.say(fingerprint === undefined ? `${done}${quiet}` : `${done} Fingerprint: ${fingerprint}`);
  } catch (error) {
    notifier.failed(error);
  } finally {
    running = false;
    go.disabled = false;
  }
}
