// The pass file's form and the box origin. Pure. Two lines: the origin and the token.
import { parseBearer } from '../../src/pure/tokens.ts';

export interface Pass {
  readonly origin: string;
  readonly token: string;
}

/** `https://host[:port]` and nothing more (a closing slash is allowed); the origin in its normal form, or undefined. */
export function parseOrigin(text: string): string | undefined {
  const url = URL.parse(text);
  if (url === null || url.protocol !== 'https:') return undefined;
  return text === url.origin || text === `${url.origin}/` ? url.origin : undefined;
}

export const formatPass = (pass: Pass): string => `${pass.origin}\n${pass.token}\n`;

export function parsePass(text: string): Pass | undefined {
  const [first, second, ...rest] = text.split('\n');
  const origin = first === undefined ? undefined : parseOrigin(first);
  const bearer = parseBearer(second === undefined ? undefined : `Bearer ${second}`);
  if (origin === undefined || bearer.kind !== 'token' || rest.join('\n') !== '') return undefined;
  return { origin, token: bearer.token };
}
