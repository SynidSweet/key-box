# Probe report: Anthropic Workload Identity Federation from Vercel

Probed 2026-12-19. Question: can an app backend on Vercel call the Claude API with no Anthropic key at all, by trading the
function's own Vercel OIDC token for a short-lived Anthropic token? This matters to the shared AI relays (power-generator's
design): with federation there is no Anthropic key for the key box to hold, push or rotate, and none an agent could read from the
deployed backend.

Setup: a throwaway Vercel project in the owner's team, production only, two functions. One reports the token's claims and never the
token. The other does the exchange behind a random gate value. The owner made the Anthropic side in the Console's "Connect workload"
wizard: tile Custom OIDC, issuer `https://oidc.vercel.com/<team>` with discovery, single-use check left on, maximum token lifetime
2 hours, and a rule that matches the exact subject `owner:<team>:project:<project>:environment:production` and the audience
`https://api.anthropic.com`, with scope `workspace:inference` and one workspace. The organization, rule, service account and workspace
ids are not secret, but they stay out of this public repo.

## Items

| id | request | answer (names only) | result |
|---|---|---|---|
| `anthropic.wif-vercel-token` | read the function's `x-vercel-oidc-token` header | RS256 with a `kid`; `iss` `https://oidc.vercel.com/<team>`; `aud` `https://vercel.com/<team>`; lifetime 7200 s; **no `jti`**; the same token across requests | VERIFIED |
| `anthropic.wif-console-audience` | the Console's issuer page | "Required audience: https://api.anthropic.com"; maximum lifetime defaults to 1 hour (a 2-hour Vercel token is refused at 1) | VERIFIED |
| `anthropic.wif-vercel-audience` | `getVercelOidcToken({ audience: 'https://api.anthropic.com' })` from `@vercel/oidc` 6.0.5 | the same `iss` and `sub`, `aud` `https://api.anthropic.com`, lifetime 7200 s, no `jti` | VERIFIED |
| `anthropic.wif-exchange` | the TypeScript SDK's `oidcFederationProvider` with that token, then `models.list({limit:5})` and one `messages.create` on `claude-opus-5-5` | 5 models; `stop_reason` `end_turn` | VERIFIED |
| `anthropic.wif-reexchange` | a second client exchanges the same cached Vercel token again (what a relay does when its Anthropic token runs out) | accepted: Vercel's token carries no `jti`, so Anthropic's single-use check does not apply to it | VERIFIED |
| `anthropic.wif-wrong-audience` | negative control: the exchange with the plain function token (`aud` `https://vercel.com/<team>`) | 401 `authentication_error` "Authentication failed" (the SDK's `WorkloadIdentityError`) | VERIFIED: the rule pins the audience |

Not probed: a token from another project or environment (a preview deployment is behind Vercel's login, so the subject pin was not
tried from outside); token refresh after the 2-hour Vercel token rotates; the `workspace:developer` scope.

## Facts for the relay design

- A relay on Vercel needs no Anthropic key. Its non-secret settings are the rule id, organization id, service account id and
  workspace id; `ANTHROPIC_API_KEY` must be unset everywhere it runs, because the SDK lets that key win over federation.
- Get the token per request with `getVercelOidcToken({ audience: 'https://api.anthropic.com' })` (it needs the request context, not
  module scope) and hand the SDK a provider that returns it. `@vercel/oidc` caches the exchanged token and refreshes it with 60 to 65
  minutes left.
- One rule per relay project and environment: the subject names the team, the project and the environment, so a rule cannot be
  used from another project's deployment. Renaming the project or team changes the subject and breaks the rule.
- The issuer's maximum token lifetime must be at least 2 hours for Vercel function tokens.
- What federation does not cover: any vendor without it (OpenAI, ElevenLabs, Stripe and the rest still need keys from the box), and
  code deployed into the relay itself, which can always call Claude as the relay. The relay's own deploy path stays the boundary.

Sources: https://platform.claude.com/docs/en/manage-claude/workload-identity-federation,
https://platform.claude.com/docs/en/manage-claude/wif-reference, https://vercel.com/docs/oidc/reference.
