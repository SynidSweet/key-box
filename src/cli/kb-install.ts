// kb-install (KBOX-6): the root oneshot started by kb-install.path whenever a `*.request` appears in core's staging. It runs
// from the RUNNING release: systemd starts /opt/keybox/current/bin/node on /opt/keybox/current/src/cli/kb-install.ts, Node
// resolves the main module's real path once, and every module below is a static import loaded before the first step, so a
// rollback after the switch never loads code from the new release. stdout carries a count, never a request's content.
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute } from 'node:path';
import { DOMAIN_NAME } from '../pure/actions.ts';
import { parseWordlist } from '../pure/codes.ts';
import { TIME_OK_FILE } from '../pure/time-gate.ts';
import { steadyClock, systemClock, systemScheduler } from '../shell/clock.ts';
import { wireInstaller } from '../shell/install-wiring.ts';
import { runInstaller } from '../shell/installer.ts';
import type { InstallPaths } from '../shell/installer.ts';
import { FOR_UPDATE, SELF_CHECK } from '../shell/systemd.ts';

const absolute = (value: string | undefined, fallback: string): string => {
  const path = value ?? fallback;
  if (!isAbsolute(path)) throw new RangeError('kb-install paths are absolute');
  return path;
};

function readPaths(env: NodeJS.ProcessEnv): InstallPaths {
  return {
    staging: absolute(env['KB_STAGING_DIR'], '/var/lib/keybox/staging'),
    releases: absolute(env['KB_RELEASES_DIR'], '/opt/keybox/releases'),
    current: absolute(env['KB_CURRENT'], '/opt/keybox/current'),
    trustFile: absolute(env['KB_TRUST_FILE'], '/etc/keybox/trust.json'),
    codesDir: absolute(env['KB_CODES_DIR'], '/etc/keybox/codes'),
    results: absolute(env['KB_INSTALL_RESULTS'], '/var/lib/keybox-install'),
    bootIdFile: absolute(env['KB_BOOT_ID_FILE'], '/proc/sys/kernel/random/boot_id'),
  };
}

/** KB_DOMAIN (the box's full host name), set by the bootstrap's drop-in: setup is checked against it. Unset, setup is refused; malformed, the run stops. */
function readDomain(env: NodeJS.ProcessEnv): string | undefined {
  const domain = env['KB_DOMAIN'];
  if (domain !== undefined && !DOMAIN_NAME.test(domain)) throw new RangeError('KB_DOMAIN is not a domain name');
  return domain;
}

const readWordlist = (): readonly string[] => parseWordlist(readFileSync(new URL('../data/wordlist.txt', import.meta.url), 'utf8'));

async function main(): Promise<number> {
  const env = process.env;
  const paths = readPaths(env);
  const wordlist = readWordlist();
  // The deploy unit sets it (the time gate); unset, as in the tests, there is no gate.
  const timeOkFile = env['KB_TIME_OK_FILE'];
  const units = {
    systemctl: absolute(env['KB_SYSTEMCTL'], '/usr/bin/systemctl'),
    units: ['keybox.service', 'keyrelay.service', 'caddy.service'],
    healthSockets: [absolute(env['KB_CORE_SOCKET'], '/run/keybox/http.sock'), absolute(env['KB_RELAY_SOCKET'], '/run/keyrelay/http.sock')],
    ...(timeOkFile === undefined ? {} : { timeOkFile }),
    wait: (ms: number) => new Promise<void>((resolve) => void systemScheduler.after(ms, resolve)),
  };
  // KBOX-6: every budget and every unit bound on one steady clock, made here at start; the wall clock for shared times only.
  const answered = await runInstaller(
    wireInstaller(
      { paths, units, wordlist, domain: readDomain(env), ...(timeOkFile === undefined ? {} : { timeAuthenticated: () => existsSync(timeOkFile) }), journal: (code) => void process.stderr.write(`kb-install: ${code}\n`) },
      { wall: systemClock, steady: steadyClock() },
    ),
  );
  process.stdout.write(`kb-install: ${answered.length} answered\n`);
  return 0;
}

/** `--self-check`, run by the installing release's kb-install on a new release before it counts as healthy: every module
 * above is a static import, so reaching this line loaded them all; the wordlist is read too. Nothing else is touched. */
function selfCheck(forUpdate: boolean): number {
  readWordlist();
  // The installing release passes its own KB_TIME_OK_FILE: a release that renames the variable or moves the path is
  // refused here, so the host's unit (which an update never changes) and this release cannot disagree.
  return forUpdate && process.env['KB_TIME_OK_FILE'] !== TIME_OK_FILE ? 1 : 0;
}

// A refusal is a decided outcome written as a result (exit 0); only a run that could not start or read staging fails.
process.exitCode = process.argv[2] === SELF_CHECK ? selfCheck(process.argv[3] === FOR_UPDATE) : await main();
