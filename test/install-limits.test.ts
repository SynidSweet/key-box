// KBOX-6: the time limits of one install fit inside each other. The unit's own limit can only change with a new card, so it is
// generous; what a slow card and a slow processor need was measured in the emulated machine of scripts/vm-rehearsal (2027-01-01).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { directives } from './kit/index.ts';
import { BUDGET } from '../src/pure/bench.ts';
import { COPY_DEADLINE_MS, MIN_HEALTH_MS, RESTART_WITHIN_MS, RUN_BUDGET_MS, SELF_CHECK_WITHIN_MS } from '../src/shell/installer.ts';
import { HEALTH_WITHIN_MS } from '../src/shell/systemd.ts';

const unitLimitMs = (): number => {
  const [value] = directives(readFileSync(new URL('../deploy/kb-install.service', import.meta.url), 'utf8'), 'Service').get('TimeoutStartSec') ?? [];
  const seconds = /^(\d+)s$/.exec(value ?? '')?.[1];
  assert.ok(seconds !== undefined, `TimeoutStartSec in seconds: ${value}`);
  return Number(seconds) * 1000;
};

test('KBOX-6 a copy that uses all its time still leaves a restart, the load checks (they share one window), a health check and the rollback restart inside the run', () => {
  const afterCopy = RESTART_WITHIN_MS + SELF_CHECK_WITHIN_MS + MIN_HEALTH_MS + RESTART_WITHIN_MS;
  assert.ok(COPY_DEADLINE_MS + afterCopy <= RUN_BUDGET_MS, `${COPY_DEADLINE_MS} + ${afterCopy} > ${RUN_BUDGET_MS}`);
});

test('KBOX-6 systemd never ends a run that keeps to its budget: the unit allows at least 10 s more', () => {
  assert.ok(unitLimitMs() >= RUN_BUDGET_MS + 10_000, `${unitLimitMs()} < ${RUN_BUDGET_MS} + 10000`);
});

test('KBOX-6 the limits are at least twice what the emulated arm64 machine needed (copy 51.5 s, load check 10.1 s), and the first start reports half of them as its budget', () => {
  assert.ok(COPY_DEADLINE_MS >= 2 * 51_500 && SELF_CHECK_WITHIN_MS >= 2 * 10_100, `${COPY_DEADLINE_MS}, ${SELF_CHECK_WITHIN_MS}`);
  assert.deepEqual([BUDGET.copy_ms, BUDGET.self_check_ms], [COPY_DEADLINE_MS / 2, SELF_CHECK_WITHIN_MS / 2]);
  assert.ok(HEALTH_WITHIN_MS >= 2 * BUDGET.core_start_ms, 'a core that starts within its budget is well inside the health check');
});
