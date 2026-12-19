// KBOX-55 (revision 9): the box key's public keys reach Google by one call, `publishJwks`: the workload identity provider's `oidc.jwksJson` is
// set to exactly the keys given. The upload and the retire are the same call: only the set differs (N and N' in `issuing`, N' alone in
// `revoking`). It is authorised by a token of `kbox-wif` (the minter's use `wif`, scope `IAM_SCOPE`), whose exchange is signed with the
// current generation, so a Google that no longer trusts the key the box signs with answers `untrusted`.
//
// The PATCH goes through `RegistryDeps.identityHttp`, the client of caller `identity`, which is the one that may reach iam.googleapis.com
// (KBOX-47); this file is the only reader of it (the arch check `identity http reads`). STS and IAM Credentials stay on the adapters' client.
//
// UNVERIFIED (google.provider-patch): the URL with the project number, `updateMask=oidc.jwksJson`, `jwksJson` as JSON text, and whether a 200
// is an Operation applied by the time it answers. The answer is not polled: the proof after the lead is the check. A wrong call shape fails
// closed (`refused`): Google's list is left as it was and the current key stays current.
import type { BoxKeyPublisher, PublishVerdict, RegistryDeps } from '../../ports/platform.ts';
import type { HttpResponse } from '../../ports/http.ts';
import type { Lent } from '../../ports/types.ts';
import { decodeJsonBody } from '../../pure/schemas.ts';
import { GoogleError } from './errors.ts';
import { send } from './minter.ts';
import type { Minter } from './minter.ts';
import { jwksDocument, providerOf } from './oidc.ts';
import { GOOGLE_ID } from './scope.ts';

export const IAM_HOST = 'iam.googleapis.com';
const PROVIDER_PREFIX = `//${IAM_HOST}/`;

/** STS statuses that say nothing about the key: a rate limit and a request timeout. The exchange is tried again, the proof is kept. */
const NOT_ABOUT_THE_KEY = new Set([408, 429]);

/** The minter's failures that are an answer about the publish; any other failure is thrown. */
function verdictOf(error: GoogleError): PublishVerdict | undefined {
  switch (error.code) {
    case 'sts_refused':
      return error.status !== undefined && NOT_ABOUT_THE_KEY.has(error.status) ? 'unreachable' : 'untrusted';
    case 'impersonation_refused':
      return 'refused';
    case 'sts_failed':
    case 'impersonation_failed':
    case 'unreachable':
    case 'bad_answer':
      return 'unreachable';
    case 'identity_unconfigured':
      return 'publish_unconfigured';
    default:
      return undefined;
  }
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The PATCH's answer as a verdict: a 200 object without `error` is `ok`; a 200 with one and any 4xx is `refused`; anything else is `unreachable`. */
function answerOf(response: HttpResponse): PublishVerdict {
  if (response.status >= 400 && response.status < 500) return 'refused';
  if (response.status !== 200) return 'unreachable';
  const parsed = decodeJsonBody(response.body);
  if (!parsed.ok || !isRecord(parsed.value)) return 'unreachable';
  return 'error' in parsed.value ? 'refused' : 'ok';
}

/**
 * Sets the provider's JWKS to `keys`, signed for with `signer`. Before any call: the audience must be a provider of the default form
 * (`audience_form`), and core must have configured the box's identity, its project, the minter's parts and the identity client
 * (`publish_unconfigured`). A key that cannot be made a public key is thrown, so no upload ever holds fewer keys than asked.
 */
export async function publishJwks(deps: RegistryDeps, minter: Minter, keys: readonly Lent[], signer: Lent): Promise<PublishVerdict> {
  const { identity, identityHttp } = deps;
  if (identity === undefined) return 'publish_unconfigured';
  let provider: string;
  try {
    provider = providerOf(identity);
  } catch (error) {
    if (error instanceof GoogleError && error.code === 'identity_malformed') return 'audience_form';
    throw error;
  }
  if (identity.wifProject === undefined || !GOOGLE_ID.test(identity.wifProject) || identityHttp === undefined) return 'publish_unconfigured';
  const document = JSON.stringify(await jwksDocument(keys));
  try {
    const token = await minter.mint({ use: 'wif' }, signer);
    const body = Buffer.from(JSON.stringify({ oidc: { jwksJson: document } }), 'utf8');
    const url = `https://${IAM_HOST}/v1/${provider.slice(PROVIDER_PREFIX.length)}?updateMask=oidc.jwksJson`;
    const response = await token.token.use((bytes) =>
      send(identityHttp, { method: 'PATCH', url, headers: { authorization: `Bearer ${Buffer.from(bytes).toString('utf8')}`, 'content-type': 'application/json' }, body }),
    );
    return answerOf(response);
  } catch (error) {
    const verdict = error instanceof GoogleError ? verdictOf(error) : undefined;
    if (verdict === undefined) throw error;
    return verdict;
  }
}

/** The publisher the Google entry gives the box key's kit: `publishJwks` over the entry's deps and minter. */
export const createBoxKeyPublisher = (deps: RegistryDeps, minter: Minter): BoxKeyPublisher => ({ publish: (keys, signer) => publishJwks(deps, minter, keys, signer) });
