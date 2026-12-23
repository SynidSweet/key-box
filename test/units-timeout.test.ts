// KBOX-6: the bounded unit calls take their bound from a clock that may have fractions (kb-bench's is performance.now), and
// Node's spawnSync refuses a non-integer timeout. Real stub scripts in a temp dir stand for systemctl and a release's node.
import assert from 'node:assert/strict';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { runBench } from '../src/cli/kb-bench.ts';
import type { BenchDeps } from '../src/cli/kb-bench.ts';
import { benchUnits } from '../src/cli/kb-bench.ts';
import { systemdUnits } from '../src/shell/systemd.ts';
import { systemScheduler } from '../src/shell/clock.ts';
import { tempDir } from './kit/index.ts';

const script = (path: string, body: string): void => {
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, `#!/bin/sh\n${body}\n`);
  chmodSync(path, 0o755);
};

test('KBOX-6 a restart, a self-check and a join check bounded on a clock with fractions run their command to the end', async (t) => {
  const dir = await tempDir(t);
  const log = join(dir, 'ran');
  const systemctl = join(dir, 'systemctl');
  script(systemctl, `echo restart >> '${log}'`);
  const release = join(dir, 'release');
  script(join(release, 'bin', 'node'), `echo node >> '${log}'`);
  const units = systemdUnits({ systemctl, units: ['a.service'], healthSockets: [], clock: { now: () => 0.25 }, wait: () => Promise.resolve() });
  await units.restart(1000.5);
  assert.equal(readFileSync(log, 'utf8'), 'restart\n', 'the restart ran');
  assert.equal(await units.selfCheck(release, 1000.5), true, 'the self-check ran and passed');
  assert.equal(await units.joinCheck(release, 1000.5), true, 'the join check ran and passed');
  assert.equal(readFileSync(log, 'utf8'), 'restart\nnode\nnode\n');
});

test('KBOX-6 the bench measures the update check on its real performance.now clock: bench facts carry self_check_ms, not "rehearsal check failed"', async (t) => {
  const dir = await tempDir(t);
  const release = join(dir, 'current');
  script(join(release, 'bin', 'node'), 'exit 0');
  mkdirSync(join(release, 'src', 'cli'), { recursive: true });
  writeFileSync(join(release, 'src', 'cli', 'kb-install.ts'), 'export {};\n');
  writeFileSync(join(release, 'src', 'cli', 'kb-join.ts'), 'export {};\n');
  writeFileSync(join(release, 'runtime.lock'), '# pins\n');
  const install = join(dir, 'install');
  mkdirSync(install);
  writeFileSync(join(dir, 'meminfo'), 'MemTotal: 948136 kB\nMemAvailable: 610500 kB\n');
  const facts = join(dir, 'state', 'bootstrap-facts.json');
  const clock = { now: () => performance.now() };
  const instant = { sha256: () => undefined, es256: () => undefined, walCommit: () => undefined, jsonRegex: () => undefined };
  const deps: BenchDeps = {
    clock, scheduler: systemScheduler, factsFile: facts, meminfoFile: join(dir, 'meminfo'), peakRssKb: () => 51_200,
    releaseDir: release, installDir: install, random: { bytes: () => Uint8Array.from([1, 2, 3, 4, 5, 6]) },
    units: benchUnits(clock), workloads: instant,
  };
  assert.equal(await runBench(deps), 0);
  assert.equal(existsSync(facts), true);
  const bench = (JSON.parse(readFileSync(facts, 'utf8')) as { bench: { update: Record<string, unknown> } }).bench;
  assert.equal(typeof bench.update['self_check_ms'], 'number', JSON.stringify(bench.update));
});
