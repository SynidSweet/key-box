// The journey box for J1: the approval half of core (approveWorld, no owner yet) with the rotation unit wired beside it as
// main-core.ts wires them: the executors of rotate_key and add_key reach rotation once it is open, so a phone approval through the
// real /app routes runs the real rotation. The platform is the in-memory fake (scope {items:['admin']} makes an admin key).
// Imported by journey files; run directly, this file does nothing.
import type { TestContext } from 'node:test';
import type { Executor } from '../../src/shell/approvals.ts';
import type { Route } from '../../src/shell/http.ts';
import { keyRoutes } from '../../src/shell/key-routes.ts';
import { openRotation } from '../../src/shell/rotation.ts';
import type { Rotation } from '../../src/shell/rotation.ts';
import type { PlatformSource } from '../../src/shell/rotation-ports.ts';
import type { KeyClass, Scope } from '../../src/ports/types.ts';
import { FakePlatformWorld } from '../fakes/platform.ts';
import { issuerWith } from '../fakes/platform-entry.ts';
import { seededRandom } from '../kit/index.ts';
import { approveWorld } from '../support/approve-world.ts';
import type { World } from '../support/approve-world.ts';

export interface AdminBox extends World {
  readonly rotation: Rotation;
  readonly platform: FakePlatformWorld;
  /** A control call with mission control's token. */
  api(path: string, json?: unknown): ReturnType<World['call']>;
}

/** A route list not built yet: each route answers from whatever the list holds when a request comes. */
function lateRoutes(shape: readonly Route[], resolve: () => readonly Route[]): Route[] {
  return shape.map((r) => ({
    ...r,
    run: (input) => {
      const real = resolve().find((x) => x.method === r.method && x.path === r.path);
      if (real === undefined) throw new RangeError(`no route ${r.method} ${r.path} wired`);
      return real.run(input);
    },
  }));
}

/** A box that has no owner yet, with rotation and the key routes wired. */
export async function adminBox(t: TestContext): Promise<AdminBox> {
  let rotation: Rotation | undefined;
  const viaRotation = (kind: 'rotate_key' | 'add_key'): Executor => (approval) => {
    const executor = rotation?.executors[kind];
    if (executor === undefined) throw new RangeError('rotation is not open');
    return executor(approval);
  };
  const w = await approveWorld(t, {
    noSetup: true,
    executors: { rotate_key: viaRotation('rotate_key'), add_key: viaRotation('add_key') },
    routes: lateRoutes(keyRoutes({} as never), () => rotation?.routes ?? []),
  });
  const fake = new FakePlatformWorld(seededRandom(12));
  const classify = (scope: Scope): KeyClass => (Array.isArray(scope['items']) && scope['items'].includes('admin') ? 'admin' : 'ordinary');
  const kit = { issuer: issuerWith(fake.issuer, { classify }), lister: fake.lister, verifier: fake.verifier };
  const source: PlatformSource = {
    platform: (id) => {
      if (id !== 'fake') return undefined;
      return kit;
    },
    destination: () => undefined,
    master: () => ({ ok: true, value: fake.master() }),
    masters: () => [{ at: {}, value: fake.master() }],
  };
  const opened = openRotation({ parts: w.parts, approvals: w.core.approvals, approvalRecords: w.core.approvals, approvers: w.core.approvers, push: w.push, clock: w.clock, scheduler: w.clock, random: seededRandom(13), audit: w.parts.audit, source });
  rotation = opened;
  const control = w.token('mission-control', 'control');
  return Object.assign(w, { rotation: opened, platform: fake, api: (path: string, json?: unknown) => w.call(path, { token: control, ...(json === undefined ? {} : { json }) }) });
}
