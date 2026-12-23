// KBOX-58: the one place the verifier is asked. A verify target, an optional stored hint and the one call to `verify` are built here, so every
// caller (the paste checks, the take, the settle job, the daily check, the revoke confirmation) keeps only its own policy: where the value
// and the master come from, what a refused master does, and whether to ask again.
import type { Verifier, VerifyTarget } from '../ports/issuer.ts';
import type { Lent } from '../ports/types.ts';
import { verifyTargetOf } from './rotation-ports.ts';

/** A stored verify hint as a target member (KBOX-40): absent, not undefined, when there is none. */
export function hintMember(hint: string | undefined): { readonly hint?: string } {
  return hint === undefined ? {} : { hint };
}

/** The target a verifier is asked about. The master is added only through `verifyTargetOf` (the one place a master reaches a verifier). */
export function verifyTargetAt(verifier: Pick<Verifier, 'needsMaster'>, where: { readonly platform: VerifyTarget['platform']; readonly at: VerifyTarget['at']; readonly hint: string | undefined }, master: Lent | undefined): VerifyTarget {
  return verifyTargetOf(verifier, { platform: where.platform, at: where.at, ...hintMember(where.hint) }, master);
}

/** One ask: the verifier's verdict, or `unreachable` when it throws, whether synchronously or by rejecting (it has not answered). */
export async function askOnce(verifier: Pick<Verifier, 'verify'>, value: Lent, target: VerifyTarget): Promise<'ok' | 'rejected' | 'unreachable'> {
  try {
    return await verifier.verify(value, target);
  } catch {
    return 'unreachable';
  }
}

/** The caller's master choice, made only for a verifier that declares `needsMaster`; any other verifier causes no lookup. */
export function masterFor<T>(verifier: Pick<Verifier, 'needsMaster'>, choose: () => T): T | undefined {
  return verifier.needsMaster === true ? choose() : undefined;
}
