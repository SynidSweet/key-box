// The command line, parsed once into a closed type. Pure. A problem never repeats what was typed.
import { parseArgs } from 'node:util';
import type { ParseArgsConfig } from 'node:util';
import { ENROL_LABEL, PROPOSAL_ROUTE_KINDS, parseAction } from '../../src/pure/actions.ts';
import type { Action } from '../../src/pure/actions.ts';
import { parseOrigin } from './pass.ts';

export const HELP = `kbox: run your key box from this machine.

The key box keeps API keys. It asks you on your phone before anything that matters.

First connect this machine, once:
  kbox connect --box https://<the box's host> [--label <name of this machine>]
      Makes a pass for this machine and waits until you let it in on the phone.

Then:
  kbox status [--json]
      The box's release, its machines and keys, and what waits on the phone. It also keeps the names
      of the keys on this machine, for \`kbox keys\`.
  kbox keys
      Prints the key names that the last status kept, master keys first. Needs no box: use it to
      know what to replace if the box is lost or stolen.
  kbox add-key --platform <p> --name <NAME> --project <label> [--project <label>]
               [--scope <item>] [--at-project <id>] [--at-region <r>] [--admin] [--label <machine>]
      Adds a key. NAME is in capitals, like OPENAI_API_KEY. --at-project and --at-region say where
      the platform holds it. --admin keeps it as an admin key: programs on a machine you allow
      can then use it through the box without seeing it. --label lets that machine use it.
  kbox grant <keyref> <machine>
      Asks to let a machine use a key. The keyref is platform/project/NAME, as status shows it.
  kbox propose '<action as JSON>'
      Asks for any other change, for example '{"kind":"delete_key","keyref":"p/x/NAME"}'.
  kbox update <40-hex commit> [--repo <dir>] [--wait]
      Sends that commit of the key box to the box as an update. You approve it on the phone.
      --wait follows it until it is installed, rolled back, denied or expired.
  kbox drill [--repo <dir>]
      Makes a commit that must fail to start, to test that the box rolls back. Send it with update.
  kbox help

Exit codes: 0 done, 1 refused or failed, 2 wrong usage, 3 outcome not known.
The pass is in ~/.config/keybox/control (or $KBOX_HOME). It is never printed.`;

export type Command =
  | { readonly verb: 'help' }
  | { readonly verb: 'keys' }
  | { readonly verb: 'connect'; readonly origin: string; readonly label: string | undefined }
  | { readonly verb: 'status'; readonly json: boolean }
  | { readonly verb: 'update'; readonly commit: string; readonly repo: string | undefined; readonly wait: boolean }
  | { readonly verb: 'drill'; readonly repo: string | undefined }
  | { readonly verb: 'add-key'; readonly body: object }
  | { readonly verb: 'propose'; readonly action: Action };

export type ParsedCommand = { readonly ok: true; readonly command: Command } | { readonly ok: false; readonly problem: string };

const bad = (problem: string): ParsedCommand => ({ ok: false, problem });
const ok = (command: Command): ParsedCommand => ({ ok: true, command });

/** The options and positionals of a verb; undefined for an unknown option or a missing value. */
function split<const O extends NonNullable<ParseArgsConfig['options']>>(args: readonly string[], options: O) {
  try {
    return parseArgs({ args: [...args], options, strict: true, allowPositionals: true });
  } catch (error) {
    if (error instanceof TypeError) return undefined;
    throw error;
  }
}

function proposal(input: unknown): ParsedCommand {
  const action = parseAction(input);
  if (!action.ok) return bad('that is not an action the box knows');
  if (!(PROPOSAL_ROUTE_KINDS as readonly string[]).includes(action.value.kind)) return bad(`${action.value.kind} is not asked for this way (keys: add-key; updates: update; machines: connect)`);
  return ok({ verb: 'propose', action: action.value });
}

const STRING = { type: 'string' } as const;
const MANY = { type: 'string', multiple: true } as const;
const FLAG = { type: 'boolean' } as const;

const VERBS: Readonly<Record<string, (args: readonly string[]) => ParsedCommand>> = {
  connect: (args) => {
    const s = split(args, { box: STRING, label: STRING });
    const origin = s?.values.box === undefined ? undefined : parseOrigin(s.values.box);
    if (s === undefined || s.positionals.length > 0 || origin === undefined) return bad('connect needs --box https://<host>[:port]');
    const { label } = s.values;
    if (label !== undefined && !ENROL_LABEL.test(label)) return bad('a label is 1 to 32 of a-z, 0-9 and -');
    return ok({ verb: 'connect', origin, label });
  },
  status: (args) => {
    const s = split(args, { json: FLAG });
    return s === undefined || s.positionals.length > 0 ? bad('status takes only --json') : ok({ verb: 'status', json: s.values.json === true });
  },
  keys: (args) => (args.length > 0 ? bad('keys takes nothing') : ok({ verb: 'keys' })),
  update: (args) => {
    const s = split(args, { repo: STRING, wait: FLAG });
    const [commit, ...rest] = s?.positionals ?? [];
    if (s === undefined || commit === undefined || rest.length > 0 || !/^[0-9a-f]{40}$/.test(commit)) return bad('update needs one full commit id (40 hex characters)');
    return ok({ verb: 'update', commit, repo: s.values.repo, wait: s.values.wait === true });
  },
  drill: (args) => {
    const s = split(args, { repo: STRING });
    return s === undefined || s.positionals.length > 0 ? bad('drill takes only --repo') : ok({ verb: 'drill', repo: s.values.repo });
  },
  'add-key': (args) => {
    const s = split(args, { platform: STRING, name: STRING, project: MANY, scope: MANY, 'at-project': STRING, 'at-region': STRING, admin: FLAG, label: STRING });
    const v = s?.values;
    if (s === undefined || s.positionals.length > 0 || v?.platform === undefined || v.name === undefined || v.project === undefined) return bad('add-key needs --platform, --name and --project');
    const location = { ...(v['at-project'] === undefined ? {} : { project: v['at-project'] }), ...(v['at-region'] === undefined ? {} : { region: v['at-region'] }) };
    const body = {
      platform: v.platform,
      name: v.name,
      projects: v.project,
      scope: { items: v.scope ?? [] },
      ...(Object.keys(location).length === 0 ? {} : { location }),
      ...(v.label === undefined ? {} : { label: v.label }),
      ...(v.admin === true ? { mark_admin: true } : {}),
    };
    // The box's own rule for the name is capitals.
    if (!/^[A-Z][A-Z0-9_]*$/.test(v.name) || !parseAction({ kind: 'add_key', ...body }).ok) return bad('one of the values is not of the form the box takes (the name is in capitals)');
    return ok({ verb: 'add-key', body });
  },
  grant: (args) => {
    const s = split(args, {});
    const [keyref, machine, ...rest] = s?.positionals ?? [];
    if (keyref === undefined || machine === undefined || rest.length > 0) return bad('grant needs <keyref> <machine>');
    return proposal({ kind: 'grant', keyref, machine });
  },
  propose: (args) => {
    const s = split(args, {});
    const [text, ...rest] = s?.positionals ?? [];
    if (text === undefined || rest.length > 0) return bad('propose needs one action as JSON');
    let input: unknown;
    try {
      input = JSON.parse(text);
    } catch {
      return bad('that is not JSON');
    }
    return proposal(input);
  },
};

export function parseCommand(argv: readonly string[]): ParsedCommand {
  const [verb, ...args] = argv;
  if (verb === 'help' || verb === '--help' || verb === '-h' || args.includes('--help')) return ok({ verb: 'help' });
  if (verb === undefined) return bad('no command given');
  const parse = Object.hasOwn(VERBS, verb) ? VERBS[verb] : undefined;
  return parse === undefined ? bad('unknown command') : parse(args);
}
