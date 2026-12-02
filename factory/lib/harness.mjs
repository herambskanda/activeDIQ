// Orphaned test-harness containers (T-1286). `internal/testlab/harnessdocker` labels every throw-away
// container it starts `activediq.harness=1` and `activediq.harness.pid=<owner test pid>`. A killed
// worker run can leave the container behind; Go reaps them on the *next* test start, which may be
// never. The dispatcher (after a run ends, and periodically) and `factory doctor --fix` remove them.
// Only a container whose labelled pid is dead is touched: a live sibling test run keeps its own.
import { execFile } from 'node:child_process';
import { pidAlive } from './store.mjs';

export const HARNESS_LABEL = 'activediq.harness';
export const OWNER_LABEL = 'activediq.harness.pid';

/** The docker executable (override with FACTORY_DOCKER_BIN, e.g. for tests). @param {NodeJS.ProcessEnv} [env] */
export function dockerBinary(env = process.env) {
  return env.FACTORY_DOCKER_BIN || 'docker';
}

function docker(args, env) {
  return new Promise((resolve) => {
    execFile(dockerBinary(env), args, { timeout: 20_000, encoding: 'utf8', env }, (error, stdout) => {
      resolve({ ok: !error, stdout: stdout ?? '', unavailable: error?.code === 'ENOENT' });
    });
  });
}

/**
 * Harness containers and whether their owner is still alive.
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {Promise<{available: boolean, containers: Array<{id: string, pid: number|null, alive: boolean}>}>}
 */
export async function listHarnessContainers(env = process.env) {
  const r = await docker(['ps', '-a', '--filter', `label=${HARNESS_LABEL}=1`, '--format', `{{.ID}} {{.Label "${OWNER_LABEL}"}}`], env);
  if (!r.ok) return { available: false, containers: [] };
  const containers = r.stdout.split('\n').map((l) => l.trim()).filter(Boolean).map((line) => {
    const [id, raw] = line.split(/\s+/);
    const pid = /^\d+$/.test(raw ?? '') ? Number(raw) : null;
    return { id, pid, alive: pid === null || pidAlive(pid) }; // no readable pid: not provably dead, leave it
  });
  return { available: true, containers };
}

/**
 * Remove harness containers (and their anonymous volumes, `-v`) whose labelled pid is gone.
 * @param {{env?: NodeJS.ProcessEnv, dryRun?: boolean}} [opts] dryRun: list only
 * @returns {Promise<{available: boolean, orphans: string[], removed: string[]}>}
 */
export async function reapHarnessContainers({ env = process.env, dryRun = false } = {}) {
  const { available, containers } = await listHarnessContainers(env);
  const orphans = containers.filter((c) => !c.alive).map((c) => c.id);
  const removed = [];
  if (!dryRun) {
    for (const id of orphans) if ((await docker(['rm', '-f', '-v', id], env)).ok) removed.push(id);
  }
  return { available, orphans, removed };
}
