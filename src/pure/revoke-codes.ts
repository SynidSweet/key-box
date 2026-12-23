// KBOX-17 (revision 10): the cause of a `rotation.revoke_unconfirmed` pass, a closed set. The map from every publish verdict other than
// `ok` is exhaustive, so a verdict added to `PublishVerdict` fails the typecheck here, never the audit write.
import type { PublishVerdict } from '../ports/platform.ts';

/** `no_master` and `master_ambiguous`: no master could be chosen; `not_refused`: the platform does not yet refuse the old key; the rest: the box key's retire publish. */
export const REVOKE_CODES = [
  'no_master',
  'master_ambiguous',
  'not_refused',
  'publish_refused',
  'publish_untrusted',
  'publish_unreachable',
  'publish_audience_form',
  'publish_unconfigured',
  'publish_failed',
] as const;

export type RevokeCode = (typeof REVOKE_CODES)[number];

/** The code of a retire publish the platform did not take, by verdict; `publish_failed` stands for an upload that threw (no verdict). */
export const PUBLISH_STALL_CODE = {
  refused: 'publish_refused',
  untrusted: 'publish_untrusted',
  unreachable: 'publish_unreachable',
  audience_form: 'publish_audience_form',
  publish_unconfigured: 'publish_unconfigured',
} as const satisfies { readonly [V in Exclude<PublishVerdict, 'ok'>]: RevokeCode };
