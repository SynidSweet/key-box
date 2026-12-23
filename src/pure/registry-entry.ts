// KBOX-23: the registry checks that concern an entry as a whole rather than its relay profile.
import type { PlatformEntry } from '../ports/platform.ts';
import { CORE_ONLY_HOSTS } from './egress-policy.ts';
import { isProjectOrigin } from './project-host.ts';

export type EntryFailure =
  | 'shape_twice'
  | 'shape_missing'
  | 'classify_twice'
  | 'classify_missing'
  | 'destination_twice'
  | 'bad_host'
  | 'core_only_host'
  | 'location_field_unknown'
  | 'location_prover_missing'
  | 'project_host_without_location'
  | 'master_items_bad'
  | 'verify_hints_bad'
  | 'spare_probes_bad'
  | 'box_key_publisher_alone';

/** One source of a shape and one of a class: an entry with an issuer takes each from the issuer, one without states them (KBOX-40). */
export function checkShapeSource(entry: PlatformEntry): EntryFailure | undefined {
  if (entry.issuer !== undefined) {
    if (entry.shape !== undefined) return 'shape_twice';
    return entry.classify === undefined ? undefined : 'classify_twice';
  }
  if (entry.shape === undefined) return 'shape_missing';
  return entry.classify === undefined ? 'classify_missing' : undefined;
}

/** A destination kind is provided by at most one entry, and once within an entry; returns the first platform that repeats one. */
export function checkDestinationKinds(entries: readonly PlatformEntry[]): { readonly code: EntryFailure; readonly platform: string } | undefined {
  const seen = new Set<string>();
  for (const entry of entries) {
    for (const kit of entry.destinations ?? []) {
      if (seen.has(kit.destination.kind)) return { code: 'destination_twice', platform: entry.id };
      seen.add(kit.destination.kind);
    }
  }
  return undefined;
}

const EXACT_HOST = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,63}$/;

/** A host an adapter's own calls reach: an exact lower-case DNS name, no wildcard, port, path or address literal (KBOX-23, KBOX-47). */
export const isExactHost = (host: string): boolean => host.length <= 253 && EXACT_HOST.test(host);

/**
 * KBOX-13, KBOX-23, KBOX-47: an entry's `hosts` are exact host names (`bad_host`) and none is a core-only host (`core_only_host`): the egress gate
 * serves `hosts` to caller `adapter`, and a core-only host is reachable by caller `identity` alone.
 */
export const checkHosts = (entry: PlatformEntry): 'bad_host' | 'core_only_host' | undefined => {
  const hosts = entry.hosts ?? [];
  if (hosts.some((h) => CORE_ONLY_HOSTS.includes(h))) return 'core_only_host';
  return hosts.every(isExactHost) ? undefined : 'bad_host';
};

/** Every host the entries' own adapter calls reach (the egress gate's list for caller `adapter`). */
export const registryHostsOf = (entries: readonly PlatformEntry[]): string[] => entries.flatMap((e) => [...(e.hosts ?? [])]);

const LOCATION_FIELDS: readonly string[] = ['region', 'project'];

/** KBOX-23, KBOX-57: an entry's location declares only `region` and `project` (the stored record has no other place to keep a field). */
export const checkLocationFields = (entry: PlatformEntry): 'location_field_unknown' | undefined =>
  Object.keys(entry.location ?? {}).every((f) => LOCATION_FIELDS.includes(f)) ? undefined : 'location_field_unknown';

/** KBOX-23, KBOX-57: a location field that names an upstream host is proven at proposal, so an entry declaring one has a `locationProver`. */
export const checkLocationProver = (entry: PlatformEntry): 'location_prover_missing' | undefined =>
  Object.values(entry.location ?? {}).some((rule) => rule.namesHost === true) && entry.locationProver === undefined ? 'location_prover_missing' : undefined;

/** A scope-item prefix: scope-item characters (KBOX-53), ending in `:` after at least one other. */
const MASTER_ITEM_PREFIX = /^[A-Za-z0-9_./-][A-Za-z0-9_./-]{0,126}:$/;

/** KBOX-23, KBOX-57: each `masterItems` entry is a scope-item prefix ending in `:` (Vercel `team:`). */
export const checkMasterItems = (entry: PlatformEntry): 'master_items_bad' | undefined =>
  (entry.masterItems ?? []).every((p) => MASTER_ITEM_PREFIX.test(p)) ? undefined : 'master_items_bad';

/**
 * KBOX-23, KBOX-57: a `project-host` relay profile takes its upstream host from the key's stored project, so its entry declares `project` naming a
 * host (and with it, by `checkLocationProver`, a prover): without it no key could carry a proven project, and the relay would refuse every call.
 */
export const checkProjectHostLocation = (entry: PlatformEntry): 'project_host_without_location' | undefined =>
  entry.relay !== undefined && isProjectOrigin(entry.relay.origin) && entry.location?.project?.namesHost !== true ? 'project_host_without_location' : undefined;

const VERIFY_HINT_NAME = /^[a-z0-9_]{1,32}$/;

/** KBOX-23, KBOX-40: a `verifyHints` list names its calls uniquely, each `[a-z0-9_]{1,32}` (the name rides in a body and a column). */
export const checkVerifyHints = (entry: PlatformEntry): 'verify_hints_bad' | undefined => {
  const hints = entry.verifyHints ?? [];
  return hints.every((h) => VERIFY_HINT_NAME.test(h)) && new Set(hints).size === hints.length ? undefined : 'verify_hints_bad';
};

/**
 * KBOX-72 (P1): keeping spares inactive rests on binding them, so an entry's `spares.holdsInactive` names every one of its `spares.bindsWith`
 * probes; an entry whose list lacks one (an empty list included) is refused.
 */
export const checkSpareProbes = (entry: PlatformEntry): 'spare_probes_bad' | undefined => {
  const spares = entry.spares;
  return spares === undefined || spares.bindsWith.every((probe) => spares.holdsInactive.includes(probe)) ? undefined : 'spare_probes_bad';
};

/** KBOX-23, KBOX-55: a box key publisher uploads the box key's public keys, so an entry declaring one declares the `boxKey` it publishes for. */
export const checkBoxKeyPublisher = (entry: PlatformEntry): 'box_key_publisher_alone' | undefined =>
  entry.boxKeyPublisher !== undefined && entry.boxKey === undefined ? 'box_key_publisher_alone' : undefined;
