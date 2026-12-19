// Core's update half over a real approve world and a real kb-install world (KBOX-6), with the binary fetcher a test passes:
// `POST /api/updates` as a control machine posts it, the phone's approval, and root's run. Run directly, this file does nothing.
import { join } from 'node:path';
import type { TestContext } from 'node:test';
import type { BinaryFetcher } from '../../src/shell/binary-fetcher.ts';
import { createUpdater } from '../../src/shell/updater.ts';
import { drive } from '../kit/index.ts';
import { approveWorld } from './approve-world.ts';
import type { World } from './approve-world.ts';
import { installWorld } from './install-world.ts';

export const COMMIT_C = 'c0ffee'.padEnd(40, '0');

export async function updateWorld(t: TestContext, options: { readonly binaries?: BinaryFetcher } = {}) {
  const iw = await installWorld(t);
  let world: World | undefined;
  const must = (): World => {
    if (world === undefined) throw new Error('the approve world is not up yet');
    return world;
  };
  const updater = createUpdater({
    stagingDir: iw.paths.staging,
    resultsDir: iw.paths.results,
    currentLink: iw.paths.current,
    propose: (input) => must().core.approvals.propose(input),
    approvals: () => must().core.approvals,
    events: { append: (kind, data) => must().parts.events.append(kind, data) },
    ...(options.binaries === undefined ? {} : { binaries: options.binaries }),
  });
  world = await approveWorld(t, { routes: updater.routes, executors: { install_update: updater.executor }, updateChanges: (action) => updater.changes(action) });
  const w = world;
  iw.writeTrust([{ id: w.ownerId, a: w.owner }]);
  const control = w.token('ctl-1', 'control');
  const driver = drive(join(w.stateDir, '..', 'http.sock'));
  const post = (tar: Uint8Array) =>
    driver.request({ method: 'POST', path: `/api/updates?commit=${COMMIT_C}`, headers: { 'x-kb-client-ip': '203.0.113.9', authorization: `Bearer ${control}`, 'content-type': 'application/x-tar' }, body: tar });
  return { iw, w, updater, post };
}
