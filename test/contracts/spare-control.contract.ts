import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { SpareControl } from '../../src/ports/issuer.ts';
import type { Lent } from '../../src/ports/types.ts';
import type { FakeSpareKey } from '../fakes/anthropic-keys-admin.ts';
import type { Teardown } from '../fakes/loopback.ts';

export interface SpareControlSubject {
  readonly control: SpareControl;
  readonly master: Lent;
  /** A master the platform refuses. */
  readonly wrongMaster: Lent;
  /** Puts a key on the platform. */
  add(key: FakeSpareKey): void;
  /** The status the platform holds for a key now, read behind the port's back. */
  platformStatus(id: string): string | undefined;
  /** Cuts or restores the platform. */
  setReachable(reachable: boolean): void;
  /** Makes the platform understand and refuse the next status change of a key (the adapter's 400, the fake's scripted `refused`). */
  makeRefuse(id: string): void;
}

const KEY = { id: 'apikey_spare0001', name: 'spare-one', hint: 'sk-ant-api03-ab...WXYZ', status: 'active', expiresAt: Date.UTC(2027, 5, 1, 12, 0, 0) } as const satisfies FakeSpareKey;

/** KBOX-72: what every SpareControl must do, run against the in-memory fake and against the adapter over the HTTP fake. */
export function spareControlContract(name: string, make: (t: Teardown) => SpareControlSubject | Promise<SpareControlSubject>): void {
  test(`KBOX-72 spare control contract (${name}): the listing carries each key's id, name, status, hint and expiry, and says it is complete`, async (t) => {
    const s = await make(t);
    s.add(KEY);
    s.add({ id: 'apikey_spare0002', name: 'spare-two', hint: 'sk-ant-api03-cd...ABCD', status: 'inactive', expiresAt: null });
    const listing = await s.control.listAll(s.master);
    assert.equal(listing.complete, true);
    assert.deepEqual(listing.keys.map((k) => k.id).sort(), ['apikey_spare0001', 'apikey_spare0002']);
    assert.deepEqual(listing.keys.find((k) => k.id === KEY.id), { id: KEY.id, name: KEY.name, status: 'active', hint: KEY.hint, expiresAt: KEY.expiresAt });
    assert.deepEqual(listing.keys.find((k) => k.id === 'apikey_spare0002'), { id: 'apikey_spare0002', name: 'spare-two', status: 'inactive', hint: 'sk-ant-api03-cd...ABCD', expiresAt: null });
  });

  test(`KBOX-72 spare control contract (${name}): setStatus inactive then active is done each time, the platform and the listing follow, and a repeat is done`, async (t) => {
    const s = await make(t);
    s.add(KEY);
    assert.equal(await s.control.setStatus(KEY.id, 'inactive', s.master), 'done');
    assert.equal(s.platformStatus(KEY.id), 'inactive');
    assert.equal((await s.control.listAll(s.master)).keys[0]?.status, 'inactive');
    assert.equal(await s.control.setStatus(KEY.id, 'inactive', s.master), 'done', 'inactive to inactive');
    assert.equal(await s.control.setStatus(KEY.id, 'active', s.master), 'done');
    assert.equal(s.platformStatus(KEY.id), 'active');
  });

  test(`KBOX-72 spare control contract (${name}): a key the platform does not hold is absent, and nothing else changes`, async (t) => {
    const s = await make(t);
    s.add(KEY);
    assert.equal(await s.control.setStatus('apikey_nothere01', 'inactive', s.master), 'absent');
    assert.equal(s.platformStatus(KEY.id), 'active');
  });

  test(`KBOX-72 spare control contract (${name}): a platform that understands and refuses a status change gives refused, and the key is unchanged`, async (t) => {
    const s = await make(t);
    s.add(KEY);
    s.makeRefuse(KEY.id);
    assert.equal(await s.control.setStatus(KEY.id, 'inactive', s.master), 'refused');
    assert.equal(s.platformStatus(KEY.id), 'active');
  });

  test(`KBOX-72 spare control contract (${name}): a master the platform refuses is master_refused for a status change and an incomplete empty listing, and changes nothing`, async (t) => {
    const s = await make(t);
    s.add(KEY);
    assert.equal(await s.control.setStatus(KEY.id, 'inactive', s.wrongMaster), 'master_refused');
    assert.equal(s.platformStatus(KEY.id), 'active');
    assert.deepEqual(await s.control.listAll(s.wrongMaster), { complete: false, keys: [] });
  });

  test(`KBOX-72 spare control contract (${name}): an unreachable platform is unreachable for a status change and an incomplete listing, and neither throws`, async (t) => {
    const s = await make(t);
    s.add(KEY);
    s.setReachable(false);
    assert.equal(await s.control.setStatus(KEY.id, 'inactive', s.master), 'unreachable');
    assert.equal((await s.control.listAll(s.master)).complete, false);
    s.setReachable(true);
    assert.equal(s.platformStatus(KEY.id), 'active');
  });

  test(`KBOX-72 spare control contract (${name}): holding spares inactive needs every probe that binding needs, and no probe is named twice`, async (t) => {
    const { control } = await make(t);
    for (const id of control.bindsWith) assert.ok(control.holdsInactive.includes(id), id);
    assert.equal(new Set(control.holdsInactive).size, control.holdsInactive.length);
    assert.ok(control.bindsWith.length > 0);
  });
}
