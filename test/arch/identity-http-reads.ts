// KBOX-47 (revision 9): the HTTP client of caller `identity` reaches an adapter only through `RegistryDeps.identityHttp`, and only the box key's
// JWKS publisher reads it, so no other adapter code can send a request to the one host (iam.googleapis.com) that only the publisher may reach.
// Any property access, element access or destructuring named `identityHttp` on a value typed RegistryDeps (a Pick of it included) anywhere in
// src/ outside src/platforms/google/jwks-publish.ts is refused.
import type { Violation } from './violation.ts';
import { checkMemberReads } from './member-reads.ts';

export const checkIdentityHttpReads = (root: string): Promise<Violation[]> =>
  checkMemberReads(root, {
    member: 'identityHttp',
    owners: new Set(['RegistryDeps']),
    exempt: new Set(['src/platforms/google/jwks-publish.ts']),
    code: 'identityhttp-read',
    says: "reads RegistryDeps' identityHttp outside the box key's JWKS publisher",
  });
