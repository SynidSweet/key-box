// The paste page (KBOX-12): the task's words, the owner's phrase, and a masked field. The paste goes with a passkey assertion and a device-key
// signature over the paste challenge, which binds the action as the box stored it. A refusal keeps the field so the owner can retry; the field
// is emptied only after the box stored the key.
import { browser, byId, call, fromB64u, notifier, pasteChallenge, prove } from './webauthn-client.js';

/** @typedef {{ paste_id: string, title: string, lines: string[], phrase: string, platform_link?: string, digest_b64: string, nonce_b64: string, verify_hints?: string[], verify_hint?: string, values_max?: number, spares_usable?: number }} Task */

/** @param {unknown} v @returns {v is Task} */
function isTask(v) {
  if (typeof v !== 'object' || v === null) return false;
  const o = /** @type {Record<string, unknown>} */ (v);
  const hints = o['verify_hints'];
  const hintsOk = hints === undefined || (Array.isArray(hints) && hints.every((h) => typeof h === 'string'));
  const stored = o['verify_hint'];
  const max = o['values_max'];
  const maxOk = max === undefined || (typeof max === 'number' && Number.isInteger(max) && max >= 1);
  const usable = o['spares_usable'];
  const usableOk = usable === undefined || (typeof usable === 'number' && Number.isInteger(usable) && usable >= 1);
  return ['paste_id', 'title', 'phrase', 'digest_b64', 'nonce_b64'].every((k) => typeof o[k] === 'string') && Array.isArray(o['lines']) && o['lines'].every((l) => typeof l === 'string') && hintsOk && (stored === undefined || typeof stored === 'string') && maxOk && usableOk;
}

/** Whether the select holds its options yet. */
let hintsBuilt = false;

/**
 * The choice of which read call verifies the key (KBOX-40): shown only for an entry that lists hints, once per page (a re-render for a retry
 * keeps what the owner picked), preselected with the key's stored hint. It shows call names, never a value.
 * @param {Task} task
 */
function showHints(task) {
  const hints = task.verify_hints ?? [];
  const row = byId('hint-row');
  row.hidden = hints.length === 0;
  const select = byId('hint');
  if (hints.length === 0 || hintsBuilt) return;
  hintsBuilt = true;
  const doc = browser().document;
  for (const name of ['', ...hints]) {
    const option = doc.createElement('option');
    option.value = name;
    option.textContent = name === '' ? 'No preference' : name;
    select.append(option);
  }
  select.value = task.verify_hint !== undefined && hints.includes(task.verify_hint) ? task.verify_hint : '';
}

/** The hint to send: the chosen call, or nothing when the page offers none or the owner has no preference. */
function chosenHint() {
  const value = byId('hint').value;
  return byId('hint-row').hidden || value === '' ? {} : { verify_hint: value };
}

/** The page's words for a refusal code the owner can act on; any other code keeps its display (the code, or the box's message). */
const REFUSAL_WORDS = /** @type {Record<string, string>} */ ({ duplicate: 'Already in the box: not added again.' });

/** @param {unknown} code @returns {string | undefined} */
const wordsFor = (code) => (typeof code === 'string' && Object.hasOwn(REFUSAL_WORDS, code) ? REFUSAL_WORDS[code] : undefined);

/** A failed send as the page shows it: the page's words when the box refused with a code it has words for, else the failure itself. @param {unknown} error */
function inWords(error) {
  const words = wordsFor(error instanceof Error ? /** @type {{ code?: unknown }} */ (error).code : undefined);
  return words === undefined ? error : new Error(words);
}

/** The id of the task this page is for: the fragment of its address. */
const pasteId = () => browser().location.hash.slice(1);

/**
 * The task as the box shows it. A 404 means it is no longer pending (finished, settled by a full pool, expired): no field may keep a value then.
 * @returns {Promise<Task>}
 */
async function load() {
  const reply = await fetch(`/p/${pasteId()}`, { credentials: 'same-origin' });
  const json = /** @type {{ error?: { message?: unknown } } | null} */ (await reply.json());
  if (reply.status === 404) clearFields();
  if (!reply.ok) throw new Error(typeof json?.error?.message === 'string' ? json.error.message : `The box answered ${reply.status}.`);
  if (!isTask(json)) throw new Error('the box sent a task this page does not understand');
  return json;
}

/** @param {Task} task */
function show(task) {
  const doc = browser().document;
  byId('phrase').textContent = `Your phrase: ${task.phrase}`;
  const lines = [task.title, ...task.lines].map((line) => {
    const p = doc.createElement('p');
    p.textContent = line;
    return p;
  });
  if (typeof task.platform_link === 'string') {
    const a = doc.createElement('a');
    a.textContent = 'The platform’s page for making a key';
    a.setAttribute('href', task.platform_link);
    a.setAttribute('rel', 'noreferrer');
    lines.push(a);
  }
  byId('words').replaceChildren(...lines);
  showHints(task);
  showSpares(task);
  // KBOX-71: a key change whose key now holds spares can take one instead of a paste.
  byId('use-spare').hidden = typeof task.spares_usable !== 'number';
}

byId('send').addEventListener('click', () => {
  void (async () => {
    try {
      // A fresh render each time: the box spends a nonce on every attempt, so a retry needs a new one.
      const task = await load();
      show(task);
      const n = fromB64u(task.nonce_b64);
      const proof = await prove(n, await pasteChallenge(task.paste_id, fromB64u(task.digest_b64), n));
      await call(`/p/${task.paste_id}`, { value: byId('value').value, proof, ...chosenHint() });
      byId('value').value = '';
      notifier.say('Stored. The key is in the box.');
    } catch (error) {
      notifier.failed(inWords(error));
    }
  })();
});

void load().then(show, (error) => notifier.failed(error));

// --- spare keys (KBOX-69) --------------------------------------------------------------------------------------------------------------
// A spare task takes several masked fields per submit, and several submits: a field is emptied once the box held its key, and a refused one
// keeps its key and shows the box's names-only reason. "Finished" settles the task.

/** How many fields a submit may carry, once a spare task is shown; 0 on a one-key task. */
let fieldsMax = 0;

/**
 * The spare fields in page order: each masked input and the place for the box's reason when it refuses that key.
 * @type {{ input: import('./webauthn-client.js').BrowserElement, reason: import('./webauthn-client.js').BrowserElement }[]}
 */
const fields = [];

/** @param {Task} task */
function showSpares(task) {
  const spare = typeof task.values_max === 'number';
  byId('one').hidden = spare;
  byId('spares').hidden = !spare;
  if (!spare || fieldsMax > 0) return;
  fieldsMax = task.values_max ?? 0;
  addField();
}

/** Empties every spare field and its reason: the task can take no more, so nothing on the page may still hold a key. */
function clearFields() {
  for (const field of fields) {
    field.input.value = '';
    field.reason.textContent = '';
  }
}

/** One more masked field (autocomplete off), up to the task's limit. */
function addField() {
  if (fields.length >= fieldsMax) return;
  const doc = browser().document;
  const label = doc.createElement('label');
  label.textContent = `Spare key ${fields.length + 1}`;
  const input = doc.createElement('input');
  /** @type {readonly [string, string][]} */
  const masked = [['type', 'password'], ['autocomplete', 'off'], ['autocapitalize', 'off'], ['autocorrect', 'off'], ['spellcheck', 'false']];
  for (const [name, value] of masked) input.setAttribute(name, value);
  const reason = doc.createElement('span');
  reason.className = 'status';
  label.append(input, reason);
  byId('spare-fields').append(label);
  fields.push({ input, reason });
}

/**
 * A spare submit: the box answers each value by its index, also when it held none (422, the results kept in the body).
 * @param {string} path @param {unknown} body @returns {Promise<{ results: { index: number, outcome: string, code?: string }[] }>}
 */
async function postSpares(path, body) {
  const reply = await fetch(path, { method: 'POST', credentials: 'same-origin', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const json = /** @type {{ results?: unknown, error?: { message?: unknown } }} */ (await reply.json());
  if (Array.isArray(json.results)) return { results: /** @type {{ index: number, outcome: string, code?: string }[]} */ (json.results) };
  throw new Error(typeof json.error?.message === 'string' ? json.error.message : `The box answered ${reply.status}.`);
}

/** A fresh render and proof for each submit: the box spends a nonce on every attempt. @param {(task: Task, proof: unknown) => Promise<void>} send */
function withProof(send) {
  void (async () => {
    try {
      const task = await load();
      show(task);
      const n = fromB64u(task.nonce_b64);
      await send(task, await prove(n, await pasteChallenge(task.paste_id, fromB64u(task.digest_b64), n)));
    } catch (error) {
      notifier.failed(inWords(error));
    }
  })();
}

byId('add-field').addEventListener('click', addField);

byId('send-spares').addEventListener('click', () => {
  withProof(async (task, proof) => {
    const filled = fields.filter((f) => f.input.value !== '');
    if (filled.length === 0) return notifier.say('Paste at least one key.');
    const answer = await postSpares(`/p/${task.paste_id}`, { values: filled.map((f) => f.input.value), proof });
    for (const result of answer.results) {
      const field = filled[result.index];
      if (field === undefined) continue;
      if (result.outcome === 'held') field.input.value = '';
      field.reason.textContent = result.outcome === 'held' ? '' : ` ${wordsFor(result.code) ?? `Not kept: ${result.code ?? 'refused'}`}`;
    }
    // The page's words now say how many the task holds; a task the full pool settled is gone, and the failure says so.
    show(await load());
  });
});

byId('finish').addEventListener('click', () => {
  withProof(async (task, proof) => {
    await call(`/p/${task.paste_id}`, { finished: true, proof });
    clearFields();
    notifier.say('Finished. The box keeps the spare keys.');
  });
});

// --- a spare in place of the paste (KBOX-71) ---------------------------------------------------------------------------------------------
// The same proof over the same key change approves it; the box then puts one of the key's spares in place, and the paste field is not used.

byId('use-spare').addEventListener('click', () => {
  withProof(async (task, proof) => {
    await call(`/p/${task.paste_id}`, { use_spare: true, proof });
    notifier.say('Approved. The box puts a spare key in place.');
  });
});
