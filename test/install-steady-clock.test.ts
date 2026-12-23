// KBOX-6 (amended, revision 10): kb-install runs on two clocks. Every budget and every `until` it hands the units is set
// and compared on one steady clock (the wall time read once at start, then advanced by a monotonic clock), and the wall
// clock is read only for a request's deadline, a recovery code's age and the set-aside record's name. Each test names the
// fault it catches. Tests 1 to 3 import the steady clock and the wiring inside the test, so each is red on its own before
// they exist.
import assert from 'node:assert/strict';
import { chmodSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type { TestContext } from 'node:test';
import type { Clock } from '../src/ports/clock.ts';
import { RESTART_WITHIN_MS, RUN_BUDGET_MS, SELF_CHECK_WITHIN_MS, runInstaller } from '../src/shell/installer.ts';
import type { InstallHooks, InstallPaths } from '../src/shell/installer.ts';
import { softApprover } from './kit/approver.ts';
import { FakeClock, tempDir } from './kit/index.ts';
import { WORDLIST } from './support/approve-world.ts';
import { BOOT, CADDY_BIN, DOMAIN, NODE_BIN, installWorld, lockFor } from './support/install-world.ts';
import type { InstallWorld, Tree } from './support/install-world.ts';

const HOUR_MS = 3_600_000;
const RELEASE_1: Tree = { 'runtime.lock': lockFor(NODE_BIN, CADDY_BIN), 'src/main-core.ts': 'new core\n', 'run.sh': { body: '#!/bin/sh\n', exec: true } };

/** A clock a test sets to any time, back as well as forward (FakeClock only moves forward). */
const settableClock = (ms: number): Clock & { set(to: number): void } => {
  let now = ms;
  return { now: () => now, set: (to) => void (now = to) };
};

/** kb-install's paths under a temp dir; the wiring tests never run the installer over them. */
const pathsIn = (dir: string): InstallPaths => ({
  staging: join(dir, 'staging'),
  releases: join(dir, 'releases'),
  current: join(dir, 'current'),
  trustFile: join(dir, 'trust.json'),
  codesDir: join(dir, 'codes'),
  results: join(dir, 'results'),
  bootIdFile: join(dir, 'boot_id'),
});

/** The real installer over the world, with its steady clock the world's and a separate wall clock. */
const runWithWall = (w: InstallWorld, wall: Clock, hooks?: InstallHooks): Promise<unknown> =>
  runInstaller({ paths: w.paths, units: w.units, clock: w.clock, wall, wordlist: WORDLIST, domain: DOMAIN, journal: (code) => void w.journal.push(code), ...(hooks === undefined ? {} : { hooks }) });

test('KBOX-6 steadyClock reads the wall clock once and then follows the monotonic clock: a wall step back or forward after it is made does not move it, it never answers less than before, and it answers whole milliseconds', async () => {
  const { steadyClock } = await import('../src/shell/clock.ts');
  const base = 1_700_000_000_000;
  const wall = settableClock(base);
  let elapsed = 41.5;
  const steady = steadyClock({ wall, elapsed: () => elapsed });
  assert.equal(steady.now(), base, 'at creation it answers the wall time');
  wall.set(base - HOUR_MS);
  elapsed = 100.25;
  assert.equal(steady.now(), base + 58, 'a wall step back does not move it; 58.75 ms elapsed answers 58');
  wall.set(base + 2 * HOUR_MS);
  assert.equal(steady.now(), base + 58, 'a wall step forward does not move it');
  let last = steady.now();
  for (const next of [100.5, 100.99, 101, 101.0001, 250.75, 1_000_000.125]) {
    elapsed = next;
    const now = steady.now();
    assert.equal(Number.isInteger(now), true, `elapsed ${next} answers whole milliseconds, got ${now}`);
    assert.ok(now >= last, `elapsed ${next}: ${now} is not less than ${last}`);
    assert.equal(now, base + Math.floor(next - 41.5), `elapsed ${next} answers the base plus the whole ms since creation`);
    last = now;
  }
});

/** A systemctl stand-in that takes 0.3 s and succeeds. */
const slowSystemctl = (dir: string): string => {
  const path = join(dir, 'systemctl');
  writeFileSync(path, '#!/bin/sh\nsleep 0.3\nexit 0\n');
  chmodSync(path, 0o755);
  return path;
};

test('KBOX-6 the units kb-install wires read the installer\'s clock: with the wall clock stepped an hour ahead after the steady base, a restart bounded RESTART_WITHIN_MS ahead on the installer\'s clock runs its systemctl to the end', async (t: TestContext) => {
  const { wireInstaller } = await import('../src/shell/install-wiring.ts');
  const dir = await tempDir(t);
  const start = 1_700_000_000_000;
  const wall = new FakeClock(start);
  const steady = new FakeClock(start);
  const deps = wireInstaller(
    { paths: pathsIn(dir), units: { systemctl: slowSystemctl(dir), units: ['a.service'], healthSockets: [], wait: () => Promise.resolve() }, wordlist: WORDLIST, domain: DOMAIN },
    { wall, steady },
  );
  wall.advance(HOUR_MS);
  assert.equal(deps.clock, steady, 'the installer is given the steady clock');
  assert.equal(deps.wall, wall, 'and the wall clock for the times it shares');
  await deps.units.restart(deps.clock.now() + RESTART_WITHIN_MS);
});

test('KBOX-6 the units kb-install wires read the installer\'s clock: with the wall clock stepped an hour back, a health check bounded 10 s ahead on the installer\'s clock gives up after 10 s, not 60', async (t: TestContext) => {
  const { wireInstaller } = await import('../src/shell/install-wiring.ts');
  const dir = await tempDir(t);
  const start = 1_700_000_000_000;
  const wall = settableClock(start);
  const steady = new FakeClock(start);
  let waited = 0;
  const wait = (ms: number): Promise<void> => {
    steady.advance(ms);
    wall.set(wall.now() + ms);
    waited += ms;
    return Promise.resolve();
  };
  const deps = wireInstaller(
    { paths: pathsIn(dir), units: { systemctl: join(dir, 'systemctl'), units: ['a.service'], healthSockets: [join(dir, 'core.sock'), join(dir, 'relay.sock')], wait }, wordlist: WORDLIST, domain: DOMAIN },
    { wall, steady },
  );
  wall.set(start - HOUR_MS);
  assert.equal(await deps.units.healthCheck('a'.repeat(64), deps.clock.now() + 10_000), false, 'nothing listens, so it gives up');
  assert.equal(waited, 10_000, 'it gave up at its bound on the installer\'s clock');
});

const secondApproverWorld = async (t: TestContext): Promise<{ w: InstallWorld; remove: object; secondId: string }> => {
  const w = await installWorld(t);
  const second = { id: 'ap-second-0002', a: softApprover() };
  w.writeTrust([{ id: w.ownerId, a: w.owner }, second]);
  return { w, remove: { kind: 'approver_remove', approver_id: second.id }, secondId: second.id };
};

test('KBOX-6 refused:late compares a trust request\'s deadline with the wall clock: with the wall an hour past the deadline and the steady clock before it, the request is refused late; control: with both before it, it applies', async (t) => {
  const { w, remove, secondId } = await secondApproverWorld(t);
  const before = readFileSync(w.paths.trustFile, 'utf8');
  const deadline = w.clock.now() + 1_000;
  w.request('late', { kind: 'trust', change: 'approver_remove', approval: w.proof(remove), approver_id: secondId, deadline });
  await runWithWall(w, new FakeClock(deadline + HOUR_MS));
  assert.equal(w.result('late'), 'refused:late');
  assert.equal(readFileSync(w.paths.trustFile, 'utf8'), before, 'trust.json is unchanged');
  w.request('on-time', { kind: 'trust', change: 'approver_remove', approval: w.proof(remove), approver_id: secondId, deadline });
  await runWithWall(w, new FakeClock(w.clock.now()));
  assert.equal(w.result('on-time'), 'applied', 'control: with the wall before the deadline the same request applies');
});

test('KBOX-6 a recovery code\'s age is read on the wall clock: with the wall clock past the code\'s validity and the steady clock not, the code is refused expired', async (t) => {
  const w = await installWorld(t);
  const before = readFileSync(w.paths.trustFile, 'utf8');
  w.codes.writeRecoveryCode(BOOT);
  const code = /([a-z]+(?: [a-z]+){11})/.exec(w.console.at(-1) ?? '')?.[1] ?? '';
  const replacement = w.trusted('ap-recovered-1', softApprover());
  w.request('c', { kind: 'trust', change: 'recovery', code, approvers: [replacement] });
  await runWithWall(w, new FakeClock(w.clock.now() + 30 * 60_000 + 1));
  assert.equal(w.result('c'), 'refused:expired');
  assert.equal(readFileSync(w.paths.trustFile, 'utf8'), before, 'trust.json is unchanged');
});

test('KBOX-6 a wall clock stepped an hour forward mid-copy neither times the copy out nor shortens any bound given to the units', async (t) => {
  const w = await installWorld(t);
  const start = w.clock.now();
  const wall = new FakeClock(start);
  const h = w.stage(RELEASE_1);
  w.installRequest(h);
  let stepped = false;
  await runWithWall(w, wall, {
    afterRead: () => {
      if (stepped) return;
      stepped = true;
      wall.advance(HOUR_MS);
    },
  });
  assert.equal(stepped, true, 'the copy read a file, so the wall was stepped mid-copy');
  assert.equal(w.result(h), 'installed');
  // Without the step, on a steady clock that does not move: the restart gets its 15 s, the health check runs to the
  // rollback's restart (the run's 110 s less 15 s), and the two load checks get 10 s each.
  assert.deepEqual(w.units.bounds, [
    { what: 'restart', until: start + RESTART_WITHIN_MS, at: start },
    { what: 'health', until: start + RUN_BUDGET_MS - RESTART_WITHIN_MS, at: start },
  ]);
  const release = join(w.paths.releases, h);
  assert.deepEqual(w.units.selfChecks, [{ release, until: start + SELF_CHECK_WITHIN_MS }]);
  assert.deepEqual(w.units.joinChecks, [{ release, until: start + SELF_CHECK_WITHIN_MS }]);
});

test('KBOX-6 kb-install builds the installer through wireInstaller with steadyClock() and systemClock, and calls systemdUnits nowhere else', () => {
  const source = readFileSync(new URL('../src/cli/kb-install.ts', import.meta.url), 'utf8');
  assert.match(source, /runInstaller\(\s*wireInstaller\(/, 'the installer is built by wireInstaller');
  assert.match(source, /\{\s*wall:\s*systemClock,\s*steady:\s*steadyClock\(\)\s*\}/, 'with the wall clock and a steady clock made at start');
  assert.doesNotMatch(source, /systemdUnits/, 'kb-install builds no units of its own');
});
