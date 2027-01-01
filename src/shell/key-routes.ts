// KBOX-34, KBOX-15, KBOX-16: the routes mission control and `hand-off` call to issue keys, rotate them and hand over retired values.
// All scope `control`. The class of a key is computed here and never lowered by a caller; an admin or master result waits for the phone.
import type { MetaStore } from '../ports/meta.ts';
import type { Random } from '../ports/random.ts';
import type { Action, Destination } from '../pure/actions.ts';
import { parseAction } from '../pure/actions.ts';
import { keyrefOf } from '../pure/class.ts';
import { namesHost } from '../pure/location.ts';
import { ApiError } from '../pure/errors.ts';
import { NAME } from '../pure/schemas.ts';
import type { Parsed } from '../pure/schemas.ts';
import type { Approvals } from './approvals.ts';
import { parsedRoute, route } from './http.ts';
import type { Route } from './http.ts';
import { keyConfigFor, newKeyOf, placedKey } from './new-key.ts';
import type { AddKey, RotateKey } from './new-key.ts';
import type { Orchestrator } from './orchestrator.ts';
import type { Paste } from './paste.ts';
import { isRecord, only } from './routes-approve.ts';
import { overlapOf, proposalRefusal, rotationSourceOf, verifierFor } from './rotation-ports.ts';
import type { PlatformSource, SparePool } from './rotation-ports.ts';
import type { Clock } from '../ports/clock.ts';
import type { DestinationRow, RotationStore } from './rotation-store.ts';
import type { SparePaste } from './spare-paste.ts';
import type { KeyLocation } from '../ports/types.ts';

export interface KeyRouteDeps {
  readonly store: RotationStore;
  readonly meta: MetaStore;
  readonly orchestrator: Orchestrator;
  readonly approvals: Pick<Approvals, 'propose'>;
  readonly paste: Paste;
  /** KBOX-69: which keys may have a spare task opened (`POST /api/spares`). */
  readonly spares: Pick<SparePaste, 'openRefusal'>;
  /** KBOX-71: the keys' spares, which decide whether a rotation takes a spare (an approval) or asks for a paste. */
  readonly pool: SparePool;
  readonly source: PlatformSource;
  readonly random: Random;
  readonly clock: Clock;
}

const ENV_KEY_NAME = /^[A-Z][A-Z0-9_]*$/;
const rejected =(code: string): ApiError => new ApiError('rejected', code);

interface KeyRequest {
  readonly action: Extract<Action, { kind: 'add_key' }>;
  readonly destinations: readonly Destination[];
  readonly rotateEveryDays: number | undefined;
}

/** `{platform, name, projects, scope, location?, label?, destinations?, rotate_every_days?, mark_admin?}`, closed. Members are checked by the action parser (`mark_admin` is only ever `true`). */
function parseKeyRequest(raw: unknown): Parsed<KeyRequest> {
  if (!isRecord(raw) || !only(raw, ['platform', 'name', 'projects', 'scope'], ['location', 'label', 'destinations', 'rotate_every_days', 'mark_admin'])) return { ok: false };
  const { platform, name, projects, scope, location, label, mark_admin } = raw;
  if (typeof name !== 'string' || !ENV_KEY_NAME.test(name)) return { ok: false };
  const action = parseAction({ kind: 'add_key', platform, name, projects, scope, ...(location === undefined ? {} : { location }), ...(label === undefined ? {} : { label }), ...(mark_admin === undefined ? {} : { mark_admin }) });
  if (!action.ok || action.value.kind !== 'add_key') return { ok: false };
  const listed = raw['destinations'];
  const destinations: Destination[] = [];
  if (listed !== undefined) {
    if (!Array.isArray(listed) || listed.length > 16) return { ok: false };
    for (const d of listed as unknown[]) {
      const one = parseAction({ kind: 'add_destination', keyref: 'k/k/K', destination: d });
      if (!one.ok || one.value.kind !== 'add_destination') return { ok: false };
      destinations.push(one.value.destination);
    }
  }
  const days = raw['rotate_every_days'];
  const every = days === undefined ? { ok: true as const, value: undefined } : parseDays(days);
  if (!every.ok) return { ok: false };
  return { ok: true, value: { action: action.value, destinations, rotateEveryDays: every.value } };
}

const parseDays = (v: unknown): Parsed<number> => (typeof v === 'number' && Number.isSafeInteger(v) && v >= 1 && v <= 3650 ? { ok: true, value: v } : { ok: false });

const parseKeyrefBody = (raw: unknown): Parsed<{ readonly keyref: string }> =>
  isRecord(raw) && only(raw, ['keyref']) && typeof raw['keyref'] === 'string' && NAME.test(raw['keyref']) ? { ok: true, value: { keyref: raw['keyref'] } } : { ok: false };

export function keyRoutes(deps: KeyRouteDeps): Route[] {
  const { store } = deps;

  const rowOf = (d: Destination): DestinationRow => {
    // The workstation is a delivery, not an adapter: its value is fetched by the box's own control route (KBOX-34).
    if (d.kind === 'workstation') return { kind: d.kind, target: 'workstation', readable_by: 'api' };
    const kit = deps.source.destination(d.kind);
    if (kit === undefined) throw rejected('unknown_destination');
    return { kind: d.kind, target: d.target, readable_by: kit.destination.properties().readableBy };
  };

  return [
    parsedRoute({
      method: 'POST',
      path: '/api/keys',
      surface: 'api',
      scope: 'control',
      parse: parseKeyRequest,
      handle: async ({ body, actor }) => {
        const { action } = body;
        const keyref = keyrefOf(action.platform, action.projects, action.name);
        // KBOX-55: the box's own key never enters through here, before it exists or after; the first thing asked, so no later check answers for it.
        refuseBoxMade(deps.source, action.platform, action.name);
        const config = keyConfigFor(deps.source, action.platform);
        // KBOX-57, KBOX-15: the class at the request's location (never below the class without it) and the location the entry accepts for it.
        const { klass, at } = placedKey(config, action);
        // KBOX-57: a key elsewhere is a new key; an existing reference is refused on every branch before anything is asked, opened or written.
        if (store.keyExists(keyref)) throw new ApiError('conflict', 'key_exists');
        // KBOX-34: a master is never lent, so the page's sentences about the mark and about the machine would be untrue: refused before anything is opened.
        if (klass === 'master' && action.mark_admin === true) throw rejected('mark_on_master');
        if (klass === 'master' && action.label !== undefined) throw rejected('label_on_master');
        if (klass === 'master') return masterResult(deps, action, keyref, at, actor);
        if (config.create === 'paste') {
          if (klass === 'ordinary') throw rejected('no_issuer');
          refuseUnverifiable(deps.source, action, at);
          await provenPlacement(deps.source, action, at, 'paste');
          const opened = deps.paste.open({ action, requester: { kind: 'token', label: actor } });
          return { status: 202, json: { keyref, class: klass, paste_task_id: opened.paste_id } };
        }
        // A key of a one-credential platform is added by paste, never by a run (nothing to set back): refused before an approval is asked for.
        if (!overlapOf(deps.source.platform(action.platform))) throw rejected('overlap_needs_paste');
        if (klass !== 'ordinary' && (body.destinations.length > 0 || body.rotateEveryDays !== undefined)) throw rejected('use_approvals_for_options');
        await provenPlacement(deps.source, action, at, 'run');
        if (klass !== 'ordinary') {
          const proposed = deps.approvals.propose({ action, requester: { kind: 'token', label: actor } });
          return { status: 202, json: { keyref, class: klass, approval_id: proposed.approval_id } };
        }
        const rows = body.destinations.map(rowOf);
        const created = await deps.orchestrator.create(newKeyOf(action, deps.source, rows, body.rotateEveryDays));
        if (action.label !== undefined) deps.meta.putGrant(keyref, action.label);
        return { status: 201, json: { keyref, class: klass, status: created.status } };
      },
    }),

    parsedRoute({
      method: 'POST',
      path: '/api/rotations',
      surface: 'api',
      scope: 'control',
      parse: parseKeyrefBody,
      handle: ({ body, actor }) => {
        const head = store.key(body.keyref);
        if (head === undefined) throw new ApiError('not_found');
        if (store.activeRunOf(body.keyref) !== undefined) throw new ApiError('conflict', 'run_exists');
        // KBOX-57: a stored location the entry now refuses is answered with its code, before any run, approval or paste task.
        const info = store.keyInfo(body.keyref);
        // Where a run makes the key (an approval, not a paste) the platform's master is asked first: none is `no_master`, two `master_ambiguous`; where a
        // paste would, a verifier that applies to the key (KBOX-58, `no_verifier`), before the status changes.
        const now = deps.clock.now();
        const placed = proposalRefusal(deps.source, head, info, { spares: deps.pool, now });
        if (placed !== 'ok') throw rejected(placed);
        if (head.class === 'ordinary') return { status: 201, json: { run_id: deps.orchestrator.start({ keyref: body.keyref, origin: 'agent' }).runId } };
        const action: RotateKey = { kind: 'rotate_key', keyref: body.keyref };
        // KBOX-34: a paste-source platform's key, and a master whose issuer is not selfRotate, are rotated by a paste; one with a usable spare
        // by an approval that takes it (KBOX-71).
        if (rotationSourceOf(deps.source, deps.pool, head, now) === 'paste') {
          store.setStatus(body.keyref, 'awaiting_paste');
          return { status: 202, json: { paste_task_id: deps.paste.open({ action, requester: { kind: 'token', label: actor } }).paste_id } };
        }
        const proposed = deps.approvals.propose({ action, requester: { kind: 'token', label: actor } });
        store.setStatus(body.keyref, 'awaiting_approval');
        return { status: 202, json: { approval_id: proposed.approval_id } };
      },
    }),

    // KBOX-69, KBOX-34: opens the key's spare task (the approval of adding spares to it, KBOX-7); slot conflicts answer as any paste task's do.
    parsedRoute({
      method: 'POST',
      path: '/api/spares',
      surface: 'api',
      scope: 'control',
      parse: parseKeyrefBody,
      handle: ({ body, actor }) => {
        const refused = deps.spares.openRefusal(body.keyref);
        if (refused !== undefined) throw refused;
        const opened = deps.paste.open({ action: { kind: 'add_spares', keyref: body.keyref }, requester: { kind: 'token', label: actor } });
        return { status: 202, json: { paste_task_id: opened.paste_id } };
      },
    }),
  ];
}

/** KBOX-34, KBOX-55: a request naming the platform and name of the box-made key, under any project (`POST /api/keys`), is `rejected` (`box_made`). */
function refuseBoxMade(source: PlatformSource, platform: string, name: string): void {
  if (source.platform(platform)?.boxKey?.name === name) throw rejected('box_made');
}

/**
 * KBOX-34: the answer to a master-class result of `POST /api/keys`, on an issuer platform and a paste platform alike: no issuer can make
 * another kind's master and none is asked, no approval is opened, the owner pastes it. In this order: a platform whose master the box makes
 * (its entry has a `boxKey`: `box_made_master`, KBOX-55); a key no verifier of the platform applies to (`no_verifier`, KBOX-58); then the paste task. A location
 * that names a host is proven first, as for any paste; a master that names none needs no master of its own, or the first one could never enter.
 */
async function masterResult(deps: KeyRouteDeps, action: AddKey, keyref: string, at: KeyLocation, actor: string): Promise<{ readonly status: number; readonly json: unknown }> {
  if (deps.source.platform(action.platform)?.boxKey !== undefined) throw rejected('box_made_master');
  refuseUnverifiable(deps.source, action, at);
  if (namesHost(deps.source.platform(action.platform)?.location, at)) await provenPlacement(deps.source, action, at, 'paste');
  const opened = deps.paste.open({ action, requester: { kind: 'token', label: actor } });
  return { status: 202, json: { keyref, class: 'master', paste_task_id: opened.paste_id } };
}

/**
 * KBOX-34, KBOX-58, at proposal: an `add_key` that would open a paste task (any class) is refused (`rejected`, `no_verifier`) when no verifier
 * of its platform applies to the key's scope and location: a pasted value is checked by the verifier (KBOX-12), and only the verifier can confirm
 * a pasted generation dead (KBOX-51). Throws before anything is opened, so the owner never reaches the passkey step.
 */
function refuseUnverifiable(source: PlatformSource, action: AddKey, at: KeyLocation): void {
  if (verifierFor(source.platform(action.platform), { scopeItems: action.scope.items, at }) === undefined) throw rejected('no_verifier');
}

/**
 * KBOX-57, at proposal: where the key needs its master (made by a run, or on an entry with a `locationProver`), the master chosen by the key's
 * platform, location and scope items; none is `no_master` and two `master_ambiguous`, both `rejected`. A location naming a host is then proven
 * with that master: `unseen` is `rejected` (`location_unknown`), a prover that throws is `unavailable`. Throws before anything is proposed,
 * opened or written.
 */
async function provenPlacement(source: PlatformSource, action: AddKey, at: KeyLocation, made: 'run' | 'paste'): Promise<void> {
  const kit = source.platform(action.platform);
  const prover = kit?.locationProver;
  if (made === 'paste' && prover === undefined) return;
  const master = source.master(action.platform, at, action.scope.items);
  if (!master.ok) throw rejected(master.code);
  if (prover === undefined || !namesHost(kit?.location, at)) return;
  const seen = await prover.prove(at, master.value).catch(() => {
    throw new ApiError('unavailable');
  });
  if (seen === 'unseen') throw rejected('location_unknown');
}
