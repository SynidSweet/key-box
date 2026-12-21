// KBOX-12: the parts of a pasted value's checks that a one-key paste and a spare paste (KBOX-69) share: the length floor and the one call to the
// verifier that applies to the key. Names only: a value is never echoed or logged.
import type { KeyKind, Verifier } from '../ports/issuer.ts';
import type { KeyLocation } from '../ports/types.ts';
import { makeLent } from '../pure/lent.ts';
import { verifyTargetOf } from './rotation-ports.ts';
import type { PlatformSource } from './rotation-ports.ts';

/** The core length floor of KBOX-12 (open point 2: one constant). */
export const PASTE_FLOOR_BYTES = 16;

/** Where the verifier is asked about the value: the key's platform, its stored or requested location and kind, and the read call to use. */
export interface VerifyAt {
  readonly platform: string;
  readonly at: KeyLocation;
  readonly hint: string | undefined;
  readonly kind: KeyKind;
}

/**
 * The verifier's verdict on a pasted value. KBOX-58: a verifier that needs the master gets the one KBOX-57 chooses for the key, resolved now;
 * none chosen, its own answer decides. A verifier that throws answers `unreachable`. The pasted bytes are wiped once it has answered.
 */
export async function askVerifier(source: Pick<PlatformSource, 'master'>, verifier: Verifier, where: VerifyAt, value: string): Promise<'ok' | 'rejected' | 'unreachable'> {
  const { platform, at, hint, kind } = where;
  const bytes = Uint8Array.from(Buffer.from(value, 'utf8'));
  try {
    const lent = makeLent('paste:1', () => Uint8Array.from(bytes));
    const chosen = verifier.needsMaster === true ? source.master(platform, kind.at, kind.scopeItems) : undefined;
    const asked = verifyTargetOf(verifier, { platform, at, ...(hint === undefined ? {} : { hint }) }, chosen?.ok === true ? chosen.value : undefined);
    return await verifier.verify(lent, asked).catch((): 'unreachable' => 'unreachable');
  } finally {
    bytes.fill(0);
  }
}
