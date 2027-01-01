// What `kbox` says. Pure. Plain English; a refusal or failure is one line with what to do next.
import { ENROL_LABEL } from '../../src/pure/actions.ts';
import type { Meta, OverBudget } from './answers.ts';
import type { KeyClass } from '../../src/ports/types.ts';
import type { Failure } from './box.ts';
import type { KeptList } from './kept-list.ts';

/** Text the box sent, kept from steering the terminal. */
export const clean = (text: string): string => text.replace(/[\u0000-\u001f\u007f-\u009f]/g, '?');

/** `<host>-control`, made to fit the box's label rule. */
export function defaultLabel(host: string): string {
  const suffix = '-control';
  const name = host.toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 32 - suffix.length);
  const label = `${name}${suffix}`;
  return ENROL_LABEL.test(label) ? label : 'control';
}

const NEXT: Readonly<Record<string, string>> = {
  unauthorized: 'the box does not accept this pass; if its label was revoked, delete the pass file and run `kbox connect` with another --label',
  forbidden: 'this pass may not do that',
  no_window: 'open the window for this label on the phone, then try again',
  label_taken: 'the box already knows this label; run `kbox connect` again with another --label',
  slot_taken: 'something else already waits on the phone for this; approve or deny it there, then try again',
  already_current: 'the box already runs this version; there is nothing to do',
  update_busy: 'the box is still taking another update; try again in a few minutes',
  key_exists: 'a key of this name is there already; see `kbox status`',
  run_exists: 'a change of this key is still running; see `kbox status` and try again later',
  key_deleting: 'this key is being deleted',
  mark_on_master: 'this is a master key, which is never lent and is not kept as an admin key: leave out --admin',
  label_on_master: 'this is a master key, which is never lent to a machine: leave out --label',
  location_missing: 'this key needs to know where its platform holds it; add --at-project or --at-region',
  location_bad_value: 'check the value of --at-project or --at-region',
  location_field_unknown: 'this platform does not take that --at option',
  location_unknown: 'the platform does not know that place; check --at-project or --at-region',
  location_in_scope: 'say the place with --at-project or --at-region, not as a --scope',
  unknown_platform: 'check --platform',
  no_issuer: 'the box cannot make an ordinary key on this platform; add --admin to paste one',
  no_master: 'the box holds no admin key of this platform that can make it; add that one first',
  not_found: 'the box has nothing by that name; see `kbox status`',
  bad_request: 'check the names and values you gave',
  rejected: 'the box did not accept the values; check them',
  conflict: 'see `kbox status` for the current state',
  unavailable: 'a part of the box is not ready; try again shortly',
  internal: 'look with `kbox status` before trying again',
};

export function failureLine(failure: Failure): string {
  switch (failure.kind) {
    case 'not_sent':
      return `Could not reach the box (${failure.why}); nothing was sent. Check the address and that this machine is on the box's network.`;
    case 'lost':
      return `The answer was lost (${failure.why}); the box may have done what was asked. Run \`kbox status\` to see before trying again.`;
    case 'refused': {
      const name = failure.detail === undefined || failure.detail.startsWith('apr_') ? failure.code : `${failure.code} (${clean(failure.detail)})`;
      const next = (failure.detail === undefined ? undefined : NEXT[failure.detail]) ?? NEXT[failure.code] ?? 'see `kbox status`';
      const may = failure.code === 'internal' ? 'The box failed and may have done part of what was asked' : 'The box refused';
      return `${may}: ${name}; ${next}.`;
    }
  }
}

/** 1 refused or failed; 3 not known whether the box acted. Only a call that changes something can leave that open. */
export const exitOf = (failure: Failure, changes: boolean): 1 | 3 => (changes && (failure.kind === 'lost' || (failure.kind === 'refused' && failure.code === 'internal')) ? 3 : 1);

const day = (at: number): string => new Date(at).toISOString().slice(0, 16).replace('T', ' ');

export function statusLines(meta: Meta, over: readonly OverBudget[] | null): string[] {
  const section = (title: string, lines: readonly string[]): string[] => [`${title}:`, ...(lines.length === 0 ? ['  none'] : lines.map((l) => `  ${clean(l)}`))];
  return [
    `Release: ${clean(meta.release) || 'unknown'}`,
    ...section('Machines', meta.machines.map((m) => `${m.label}  ${m.scope}${m.revoked ? '  (revoked)' : ''}`)),
    ...section('Keys', meta.keys.map((k) => `${k.keyref}  ${k.class}  ${k.status}  next change ${k.nextChangeAt === null ? 'not planned' : `${day(k.nextChangeAt)} UTC`}`)),
    ...section('Waiting for approval on the phone', meta.waiting.map((w) => `${w.title}  (until ${day(w.expiresAt)} UTC)`)),
    ...(over === null || over.length === 0 ? [] : section('Over budget on the box', over.map((o) => `${o.item}  measured ${o.measured} ${o.unit}, budget ${o.budget} ${o.unit}`))),
  ];
}

/** The one whose theft costs most comes first. */
const BY_RISK: Readonly<Record<KeyClass, number>> = { master: 0, admin: 1, ordinary: 2 };

export function keptLines(kept: KeptList): string[] {
  const keys = [...kept.keys].sort((a, b) => BY_RISK[a.class] - BY_RISK[b.class]);
  return [
    `The keys the box held at ${day(kept.taken_at)} UTC, the most dangerous first:`,
    ...(keys.length === 0 ? ['  none'] : keys.map((k) => `  ${clean(`${k.class}  ${k.keyref}  platform ${k.platform}  projects ${k.projects.join(', ')}  platform key ids ${k.platform_key_ids.join(', ') || 'none known'}`)}`)),
  ];
}
