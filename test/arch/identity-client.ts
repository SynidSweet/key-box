// KBOX-47 (revision 10): the only adapter HTTP client of caller `identity` in src/ is the one core's main-core.ts builds. Any object literal in
// src/ with a `caller: 'identity'` member is such a client's configuration; one outside src/main-core.ts, or a second there, is refused, and so
// is a tree where main-core.ts builds none (the one client is gone, so the check would pass on nothing).
import ts from 'typescript';
import type { Violation } from './violation.ts';
import { lineOf, parse, visit } from './parse.ts';
import { readText, sourcesUnder } from './tree.ts';

const OWNER = 'src/main-core.ts';

const isIdentityCaller = (node: ts.Node): boolean =>
  ts.isPropertyAssignment(node) &&
  (ts.isIdentifier(node.name) || ts.isStringLiteralLike(node.name)) &&
  node.name.text === 'caller' &&
  ts.isStringLiteralLike(node.initializer) &&
  node.initializer.text === 'identity';

export async function checkIdentityClient(root: string): Promise<Violation[]> {
  const found: Violation[] = [];
  let inOwner = 0;
  for (const file of (await sourcesUnder(root, 'src/')).filter((f) => f.endsWith('.ts'))) {
    const sf = parse(file, await readText(root, file));
    visit(sf, (node) => {
      if (!isIdentityCaller(node)) return;
      if (file === OWNER) inOwner += 1;
      if (file !== OWNER || inOwner > 1) found.push({ code: 'identity-client', file, detail: `line ${lineOf(sf, node)}: a client of caller 'identity' besides the one ${OWNER} builds` });
    });
  }
  if (inOwner === 0) found.push({ code: 'identity-client', file: OWNER, detail: "builds no client of caller 'identity'" });
  return found;
}
