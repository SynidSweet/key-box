// Registering this phone as an approver (KBOX-49, KBOX-20): the words, then a new passkey and device key proven over the
// registration challenge, with a push subscription when the phone offers one.
import { NoAnswer, adoptNext, byId, call, dropNext, markNext, nextApprover, nonce, notifier, prove, pushSubscription, registerApprover, viewChallenge } from './webauthn-client.js';

/** The box asks root, which takes at most 155 s (`src/shell/trust-installer.ts`): after that a registration it has not taken, it never will. */
const TAKEN_WITHIN_MS = 160_000;
/** What the box takes as a phrase (`src/shell/approvers.ts`). */
const PHRASE = /^[\x20-\x7e]{1,64}$/;

const JOIN = '/recover/register';
const LOST = 'The answer was lost on the way, and the box may have taken this phone. Check that Tailscale is on, wait half a minute, then press the button again: it asks the box first.';
const JOIN_LOST = 'The answer was lost on the way. If the other phone shows a request, deny it: this phone could not show you the words to compare. Then start again with new words.';

/**
 * Whether the box knows these keys. Only its refusal of their proof is a no; no answer, or a box in trouble, is thrown on.
 * @param {import('./webauthn-client.js').StoredApprover} keys
 */
async function known(keys) {
  const n = await nonce('view');
  const proof = await prove(n, await viewChallenge(n), keys);
  return call('/app/view', { proof }).then(
    () => true,
    (/** @type {unknown} */ error) => {
      if (error instanceof Error && 'status' in error && error.status === 403) return false;
      throw error;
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
  if (await known(next)) {
    await adoptNext();
    return next.open.path === path && path !== JOIN ? done : 'This phone already approves for the box: the earlier try went through.';
  }
  const now = Date.now();
  // The phone's clock was set back: the wait starts now, or it would never end.
  const at = Math.min(next.open.at, now);
  if (at !== next.open.at) await markNext({ path: next.open.path, at });
  const left = Math.ceil((at + TAKEN_WITHIN_MS - now) / 1000);
  return left > 0 ? `The box does not know this phone yet. Press the button again in ${left} second${left === 1 ? '' : 's'}.` : undefined;
}

/**
 * Sends a registration. The box's yes makes the new keys the phone's own, its refusal (4xx) drops them, and anything else leaves them open for the
 * next press. @param {string} path @param {object} body @returns {Promise<unknown>}
 */
async function send(path, body) {
  await markNext({ path, at: Date.now() });
  const answer = await call(path, body).catch(async (/** @type {unknown} */ error) => {
    if (error instanceof NoAnswer) throw new Error(path === JOIN ? JOIN_LOST : LOST, { cause: error });
    if (error instanceof Error && 'status' in error && typeof error.status === 'number' && error.status < 500) await dropNext();
    throw error;
  });
  await adoptNext();
  return answer;
}

/**
 * Registers this phone at one of the box's registration routes. Every failure is shown on the page.
 * @param {'/setup' | '/recover' | '/recover/register'} path @param {string} button @param {string} done
 */
export async function register(path, button, done) {
  const go = byId(button);
  go.disabled = true;
  try {
    const words = await settled(path, done);
    if (words !== undefined) return notifier.say(words);
    const code = byId('code').value.trim().toLowerCase().split(/\s+/).join(' ');
    const phrase = byId('phrase').value;
    if (!PHRASE.test(phrase)) return notifier.say('Write a short phrase of your own with the letters a to z, without å, ä or ö.');
    notifier.say('Waiting for the passkey…');
    const { approver, proof } = await registerApprover(await nonce('register'));
    /** @type {{ endpoint: string, p256dh: string, auth: string } | undefined} */
    let subscription;
    try {
      subscription = await pushSubscription();
    } catch (error) {
      notifier.say(`Notifications are off on this phone (${error instanceof Error ? error.message : 'refused'}); open the app to see what waits.`);
    }
    const answer = await send(path, { code, approver, proof, phrase, ...(subscription === undefined ? {} : { subscription }) });
    const quiet = typeof answer === 'object' && answer !== null && 'notifications' in answer && answer.notifications === 'refused' ? " Notifications are off: the box does not know this phone's notification service. Open the app to see what waits." : '';
    // Adding a phone (spec revision 4): the box holds this phone as pending and names it by a fingerprint the approving phone shows too.
    const fingerprint = typeof answer === 'object' && answer !== null && 'fingerprint' in answer && typeof answer.fingerprint === 'string' ? answer.fingerprint : undefined;
    notifier.say(fingerprint === undefined ? `${done}${quiet}` : `${done} Fingerprint: ${fingerprint}`);
  } catch (error) {
    notifier.failed(error);
  } finally {
    go.disabled = false;
  }
}
