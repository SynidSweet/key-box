// KBOX-40: the Anthropic adapter. Paste-only (the platform's keys are made in its console): the entry states its shape and class, verifies
// a pasted key, lists keys with the admin key, and declares its `retirer` (step 10 ends the old key of a pasted generation with it) and its `spares`
// (KBOX-72: the control of the spare key pool). No relay profile.
import type { PlatformEntry } from '../../ports/platform.ts';
import type { AdapterHttp } from '../../ports/http.ts';
import { createAnthropicLister } from './lister.ts';
import { createAnthropicRetirer } from './retire.ts';
import { createAnthropicSpares } from './spares.ts';
import { ANTHROPIC_SHAPE, anthropicValueIsMaster, classifyAnthropic } from './shape.ts';
import { createAnthropicVerifier } from './verifier.ts';

export { createAnthropicLister } from './lister.ts';
export { createAnthropicRetirer, hintMatches } from './retire.ts';
export { createAnthropicSpares } from './spares.ts';
export { AnthropicError } from './errors.ts';
export { ANTHROPIC_SHAPE } from './shape.ts';

export function createAnthropicEntry(deps: { readonly http: AdapterHttp }): PlatformEntry {
  return {
    id: 'anthropic',
    verifier: createAnthropicVerifier(deps.http),
    retirer: createAnthropicRetirer(deps),
    spares: createAnthropicSpares(deps),
    lister: createAnthropicLister(deps.http),
    keyPageUrl: 'https://platform.claude.com/settings/keys',
    shape: ANTHROPIC_SHAPE,
    classify: classifyAnthropic,
    valueIsMaster: anthropicValueIsMaster,
    hosts: ['api.anthropic.com'],
    // UNVERIFIED (anthropic.key-page): the console page that makes a key is the one the redirect from console.anthropic.com lands on.
    unverified: ['anthropic.models-verify', 'anthropic.revoked-key-answer', 'anthropic.key-list-status-filter', 'anthropic.key-retire-statuses', 'anthropic.key-formats', 'anthropic.key-page', 'anthropic.key-reactivate', 'anthropic.key-inactive-refused', 'anthropic.key-expires-at'],
  };
}
