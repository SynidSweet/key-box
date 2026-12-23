// KBOX-6: the one place kb-install pairs its two clocks. The installer sets every budget and every unit bound (`until`) on
// the steady clock, and the units compare those bounds on that same object; the wall clock goes to the installer only, for
// the times it shares with core or a person.
import type { Clock } from '../ports/clock.ts';
import type { InstallerDeps } from './installer.ts';
import { systemdUnits } from './systemd.ts';
import type { SystemdDeps } from './systemd.ts';

export interface InstallClocks {
  readonly wall: Clock;
  readonly steady: Clock;
}

export type InstallerParts = Omit<InstallerDeps, 'units' | 'clock' | 'wall'> & { readonly units: Omit<SystemdDeps, 'clock'> };

export function wireInstaller(parts: InstallerParts, clocks: InstallClocks): InstallerDeps {
  return { ...parts, units: systemdUnits({ ...parts.units, clock: clocks.steady }), clock: clocks.steady, wall: clocks.wall };
}
