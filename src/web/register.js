// Registering this phone as an approver (KBOX-49, KBOX-20): the words, then a new passkey and device key proven over the
// registration challenge, with a push subscription when the phone offers one.
import { NoAnswer, byId, call, markRegistration, nonce, notifier, openRegistration, prove, pushSubscription, registerApprover, viewChallenge } from './webauthn-client.js';

/** The box asks root, which takes at most 155 s (`src/shell/trust-installer.ts`): after that a registration it has not taken, it never will. */
const TAKEN_WITHIN_MS = 160_000;
/** What the box takes as a phrase (`src/shell/approvers.ts`). */
const PHRASE = /^[\x20-\x7e]{1,64}$/;

/** Whether the box knows the keys this phone holds. Only its refusal of their proof is a no; no answer, or a box in trouble, is thrown on. */
async function known() {
  const n = await nonce('view');
  const proof = await prove(n, await viewChallenge(n));
  return call('/app/view', { proof }).then(
    () => true,
    (/** @type {unknown} */ error) => {
      if (error instanceof Error && 'status' in error && error.status === 403) return false;
      throw error;
    },
  );
}

/**
 * Settles an earlier registration without a certain answer: the keys it sent are not to be replaced while the box may have them. Gives the words
 * to show when this press ends here, and undefined when the phone is to register anew. @param {string} path @param {string} done
 */
async function settled(path, done) {
  const open = await openRegistration();
  if (open === undefined) return undefined;
  if (await known()) {
    await markRegistration(undefined);
    return open.path === path ? done : 'This phone already approves for the box: the earlier try went through.';
  }
  const left = Math.ceil((open.at + TAKEN_WITHIN_MS - Date.now()) / 1000);
  if (left > 0) return `The box does not know this phone yet. Press the button again in ${left} second${left === 1 ? '' : 's'}.`;
  await markRegistration(undefined);
  return undefined;
}

/**
 * Sends a registration. Only an answer that says the box did not take it (4xx) or did settles it. A phone that joins (`/recover/register`) is held
 * as pending and known to nobody yet, so the box could not be asked about it later: its words say what to do.
 * @param {string} path @param {object} body @returns {Promise<unknown>}
 */
async function send(path, body) {
  if (path === '/recover/register') return call(path, body);
  await markRegistration({ path, at: Date.now() });
  try {
    const answer = await call(path, body);
    await markRegistration(undefined);
    return answer;
  } catch (error) {
    if (error instanceof NoAnswer) throw new Error('The answer was lost on the way, and the box may have taken this phone. Check that Tailscale is on, wait half a minute, then press the button again: it asks the box first.', { cause: error });
    if (error instanceof Error && 'status' in error && typeof error.status === 'number' && error.status < 500) await markRegistration(undefined);
    throw error;
  }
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
