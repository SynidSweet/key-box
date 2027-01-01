// Registering this phone as an approver (KBOX-49, KBOX-20): the words, then a new passkey and device key proven over the
// registration challenge, with a push subscription when the phone offers one.
import { NoAnswer, byId, call, nonce, notifier, prove, pushSubscription, registerApprover, viewChallenge } from './webauthn-client.js';

/** The box asks root, which takes at most 155 s (`src/shell/trust-installer.ts`): after that a registration it has not taken, it never will. */
const TAKEN_WITHIN_MS = 160_000;

/** When a registration's answer was lost. The box may have this phone's keys, so until that is settled they are not to be replaced. */
let lostAt = /** @type {number | undefined} */ (undefined);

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

/** Settles a lost answer: gives the words to show when this press ends here, and undefined when the phone is to register anew. @param {string} done */
async function settled(done) {
  if (lostAt === undefined) return undefined;
  const since = lostAt;
  if (await known()) {
    lostAt = undefined;
    return done;
  }
  const left = Math.ceil((since + TAKEN_WITHIN_MS - Date.now()) / 1000);
  if (left > 0) return `The box does not know this phone yet. Press the button again in ${left} second${left === 1 ? '' : 's'}.`;
  lostAt = undefined;
  return undefined;
}

/**
 * Registers this phone at one of the box's registration routes. Every failure is shown on the page.
 * @param {'/setup' | '/recover' | '/recover/register'} path @param {string} button @param {string} done
 */
export async function register(path, button, done) {
  const go = byId(button);
  go.disabled = true;
  try {
    const words = await settled(done);
    if (words !== undefined) return notifier.say(words);
    const code = byId('code').value.trim().toLowerCase().split(/\s+/).join(' ');
    const phrase = byId('phrase').value;
    notifier.say('Waiting for the passkey…');
    const { approver, proof } = await registerApprover(await nonce('register'));
    /** @type {{ endpoint: string, p256dh: string, auth: string } | undefined} */
    let subscription;
    try {
      subscription = await pushSubscription();
    } catch (error) {
      notifier.say(`Notifications are off on this phone (${error instanceof Error ? error.message : 'refused'}); open the app to see what waits.`);
    }
    const answer = await call(path, { code, approver, proof, phrase, ...(subscription === undefined ? {} : { subscription }) }).catch((/** @type {unknown} */ error) => {
      // A phone that joins is held as pending and known to nobody yet, so there is nothing to ask the box: its words say what to do.
      if (!(error instanceof NoAnswer) || path === '/recover/register') throw error;
      lostAt = Date.now();
      throw new Error('The answer was lost on the way, and the box may have taken this phone. Check that Tailscale is on, wait half a minute, then press the button again: it asks the box first.', { cause: error });
    });
    // Adding a phone (spec revision 4): the box holds this phone as pending and names it by a fingerprint the approving phone shows too.
    const fingerprint = typeof answer === 'object' && answer !== null && 'fingerprint' in answer && typeof answer.fingerprint === 'string' ? answer.fingerprint : undefined;
    notifier.say(fingerprint === undefined ? done : `${done} Fingerprint: ${fingerprint}`);
  } catch (error) {
    notifier.failed(error);
  } finally {
    go.disabled = false;
  }
}
