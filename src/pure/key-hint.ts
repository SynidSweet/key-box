// KBOX-40, KBOX-69: a platform's key list shows a hint of each key (Anthropic's `partial_key_hint`), never the key. The one function that tells
// whether a hint fits a value: the retirer finds the old key by it (KBOX-51 step 10) and a spare paste binds a spare by it (KBOX-69 step 6).

/**
 * Whether a list `hint` fits a key value: the hint is the start and the end of the value around `...`.
 * UNVERIFIED (anthropic.key-formats): that shape of `partial_key_hint` is assumed; a hint of another shape matches nothing.
 */
export function hintMatches(hint: string | undefined, value: string): boolean {
  if (hint === undefined) return false;
  const at = hint.indexOf('...');
  if (at < 1) return false;
  const head = hint.slice(0, at);
  const tail = hint.slice(at + 3);
  return tail.length > 0 && value.length >= head.length + tail.length && value.startsWith(head) && value.endsWith(tail);
}
