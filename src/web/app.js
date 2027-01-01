// The app shell (KBOX-8, KBOX-9, KBOX-11): a view session opens the queue; each approval, each denial and each signed
// operation asks for the passkey and the device key again over its own challenge. Box words are shown as text only. A key that waits to be
// pasted is listed too, and leads to the paste page, whose own proof is its approval (KBOX-12).
import { approvalChallenge, browser, byId, call, denialChallenge, fromB64u, nonce, notifier, operationChallenge, post, prove, viewChallenge } from './webauthn-client.js';

/**
 * @typedef {{ label: string, words: string, at: number }} Fingerprint
 * @typedef {{ approval_id: string, kind: string, title: string, lines: string[], fingerprint?: Fingerprint, digest_b64: string, nonce_b64: string }} Item
 * @typedef {{ paste_id: string, title: string }} PasteTask
 */

/** @param {unknown} v @returns {v is Fingerprint} */
function isFingerprint(v) {
  if (typeof v !== 'object' || v === null) return false;
  const o = /** @type {Record<string, unknown>} */ (v);
  return typeof o['label'] === 'string' && typeof o['words'] === 'string' && typeof o['at'] === 'number';
}

/** @param {unknown} v @returns {v is Item} */
function isItem(v) {
  if (typeof v !== 'object' || v === null) return false;
  const o = /** @type {Record<string, unknown>} */ (v);
  const fingerprintOk = o['fingerprint'] === undefined || isFingerprint(o['fingerprint']);
  return fingerprintOk && ['approval_id', 'kind', 'title', 'digest_b64', 'nonce_b64'].every((k) => typeof o[k] === 'string') && Array.isArray(o['lines']) && o['lines'].every((l) => typeof l === 'string');
}

/** @param {unknown} v @returns {v is PasteTask} */
function isPasteTask(v) {
  if (typeof v !== 'object' || v === null) return false;
  const o = /** @type {Record<string, unknown>} */ (v);
  return typeof o['paste_id'] === 'string' && typeof o['title'] === 'string';
}

/**
 * Sets a heading's text so a long name breaks after a slash before it breaks inside a word; the text itself is unchanged.
 * @param {import('./webauthn-client.js').BrowserElement} el @param {string} text
 */
function setBreakableText(el, text) {
  const doc = browser().document;
  const parts = text.split('/');
  el.replaceChildren(...parts.flatMap((part, i) => (i < parts.length - 1 ? [`${part}/`, doc.createElement('wbr')] : [part])));
}

/** @param {Item} item @param {'approve' | 'deny'} decision */
async function decide(item, decision) {
  try {
    const n = fromB64u(item.nonce_b64);
    const challenge = decision === 'approve' ? approvalChallenge : denialChallenge;
    const proof = await prove(n, await challenge(item.approval_id, fromB64u(item.digest_b64), n));
    await call(`/app/${decision}/${item.approval_id}`, { proof });
    await openQueue(decision === 'approve' ? 'Approved.' : 'Denied.');
  } catch (error) {
    notifier.failed(error);
  }
}

/** A card of the list, holding its heading. @param {string} heading */
function titled(heading) {
  const doc = browser().document;
  const box = doc.createElement('div');
  box.className = 'card';
  const title = doc.createElement('h2');
  setBreakableText(title, heading);
  box.append(title);
  return box;
}

/** @param {PasteTask} task */
function pasteCard(task) {
  const box = titled(task.title);
  const paste = browser().document.createElement('button');
  paste.textContent = 'Paste it';
  paste.addEventListener('click', () => browser().location.assign(`/paste.html#${task.paste_id}`));
  box.append(paste);
  return box;
}

/** A request of a later version of the box, which went back to this one: it is named, and nothing can be pressed. @param {string} title */
function laterCard(title) {
  const box = titled(title);
  const line = browser().document.createElement('p');
  line.textContent = 'A later version of the box opened this request, and this one cannot read it. It runs out by itself.';
  box.append(line);
  return box;
}

/** @param {Item} item */
function card(item) {
  const doc = browser().document;
  const box = titled(item.title);
  item.lines.forEach((line, i) => {
    if (item.fingerprint?.at === i) {
      // The words to compare with the other phone: the label on one line, the words below in a larger block.
      const label = doc.createElement('p');
      label.className = 'words-label';
      label.textContent = item.fingerprint.label;
      const words = doc.createElement('p');
      words.className = 'words';
      words.textContent = item.fingerprint.words;
      box.append(label, words);
      return;
    }
    const p = doc.createElement('p');
    setBreakableText(p, line);
    box.append(p);
  });
  const approve = doc.createElement('button');
  approve.textContent = 'Approve';
  approve.addEventListener('click', () => void decide(item, 'approve'));
  const deny = doc.createElement('button');
  deny.textContent = 'Deny';
  deny.className = 'deny';
  deny.addEventListener('click', () => void decide(item, 'deny'));
  box.append(approve, deny);
  return box;
}

/**
 * Shows what waits. `outcome` is what the owner just did; it stays on the page beside what is left. Approvals are shown even when the paste
 * list fails, whose failure is then said: one of them may be the update that repairs the box. @param {string} [outcome]
 */
async function openQueue(outcome) {
  const [queue, waiting] = await Promise.allSettled([call('/app/queue'), call('/app/pastes')]);
  if (queue.status === 'rejected') throw queue.reason;
  const answer = /** @type {{ phrase?: unknown, approvals?: unknown, unreadable?: unknown }} */ (queue.value);
  const items = Array.isArray(answer.approvals) ? answer.approvals.filter(isItem) : [];
  const { pastes } = /** @type {{ pastes?: unknown }} */ (waiting.status === 'fulfilled' ? waiting.value : {});
  const tasks = Array.isArray(pastes) ? pastes.filter(isPasteTask) : [];
  const later = Array.isArray(answer.unreadable) ? answer.unreadable.filter((v) => typeof v === 'object' && v !== null && typeof v.title === 'string') : [];
  const count = items.length + tasks.length + later.length;
  const phrase = byId('phrase');
  phrase.textContent = typeof answer.phrase === 'string' ? `Your phrase: ${answer.phrase}` : '';
  phrase.hidden = typeof answer.phrase !== 'string';
  byId('queue').replaceChildren(...items.map(card), ...tasks.map(pasteCard), ...later.map((request) => laterCard(request.title)));
  byId('tools').hidden = false;
  if (waiting.status === 'rejected') throw waiting.reason;
  if (outcome === undefined) {
    if (count === 0) notifier.say('Nothing waits.');
  } else {
    notifier.say(count === 0 ? `${outcome} Nothing else waits.` : outcome);
  }
}

byId('open').addEventListener('click', () => {
  void (async () => {
    try {
      const n = await nonce('view');
      await call('/app/view', { proof: await prove(n, await viewChallenge(n)) });
      await openQueue();
    } catch (error) {
      notifier.failed(error);
    }
  })();
});

/** @param {'enrol_window_open' | 'token_revoke'} kind */
async function operation(kind) {
  try {
    const op = { kind, label: byId('label').value.trim() };
    const n = await nonce('op');
    await call('/app/op', { op, proof: await prove(n, await operationChallenge(op, n)) });
    notifier.say(kind === 'enrol_window_open' ? `${op.label} may enrol for ten minutes.` : `${op.label}'s pass is revoked.`);
  } catch (error) {
    notifier.failed(error);
  }
}

byId('window').addEventListener('click', () => void operation('enrol_window_open'));
byId('revoke').addEventListener('click', () => void operation('token_revoke'));
// Adding a phone (spec revision 4): this phone asks for a one-time code; the new phone registers with it and shows a
// fingerprint; the approval then appears in this queue with the same fingerprint beside "Compare with the new phone".
byId('add-phone').addEventListener('click', () => {
  void post('/app/propose-approver-add').then(
    (answer) => {
      const code = /** @type {{ registration_code?: unknown }} */ (answer).registration_code;
      if (typeof code !== 'string') throw new Error('the box sent no registration code');
      byId('new-phone-words').textContent = code;
      byId('new-phone').hidden = false;
      notifier.say('');
    },
    (error) => notifier.failed(error),
  ).catch((error) => notifier.failed(error));
});
