// `kbox` from the command line to the exit code: 0 done, 1 refused or failed, 2 usage, 3 outcome not known.
import { resolve } from 'node:path';
import { HELP, parseCommand } from './args.ts';
import type { Command } from './args.ts';
import { boxAt } from './box.ts';
import type { Box } from './box.ts';
import { addKey, propose, status } from './commands.ts';
import { connect } from './connect.ts';
import type { Deps } from './deps.ts';
import { drillCommit } from './git.ts';
import { loadPass, passPlace } from './pass-file.ts';
import { update } from './update.ts';

/** Runs a verb that calls the box with the pass on disk. */
async function withBox(deps: Deps, run: (box: Box, origin: string) => Promise<number>): Promise<number> {
  const held = loadPass(passPlace(deps.env));
  if (held.kind !== 'pass') {
    deps.err(held.kind === 'none' ? 'This machine has no pass yet: run `kbox connect --box https://<host>` first.' : `${held.why}; nothing was sent.`);
    return 1;
  }
  return run(boxAt(held.pass.origin, deps.send, held.pass.token), held.pass.origin);
}

function drill(deps: Deps, repo: string): number {
  const made = drillCommit(deps.env, repo);
  if (!made.ok) {
    deps.err(`${made.why}; no commit was made.`);
    return 1;
  }
  deps.out(`Made a version that must fail: ${made.value}`);
  deps.out(`Send it with: kbox update ${made.value} --wait  (it must end "rolled back")`);
  return 0;
}

function run(deps: Deps, command: Command): Promise<number> | number {
  const repoOf = (named: string | undefined): string => resolve(deps.cwd, named ?? '.');
  switch (command.verb) {
    case 'help':
      deps.out(HELP);
      return 0;
    case 'connect':
      return connect(deps, command.origin, command.label);
    case 'status':
      return withBox(deps, (box) => status(deps, box, command.json));
    case 'update':
      return withBox(deps, (box) => update(deps, box, { commit: command.commit, repo: repoOf(command.repo), wait: command.wait }));
    case 'drill':
      return drill(deps, repoOf(command.repo));
    case 'add-key':
      return withBox(deps, (box, origin) => addKey(deps, box, origin, command.body));
    case 'propose':
      return withBox(deps, (box) => propose(deps, box, command.action));
  }
}

export async function main(argv: readonly string[], deps: Deps): Promise<number> {
  const parsed = parseCommand(argv);
  if (!parsed.ok) {
    deps.err(`${parsed.problem}; see \`kbox help\`.`);
    return 2;
  }
  return run(deps, parsed.command);
}
