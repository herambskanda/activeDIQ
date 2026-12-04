// How long a selection of the gate's jobs and Go packages takes, from times measured in real runs
// (`factory/affected-timings.json`, rewritten by `factory/bin/affected-timings`). Used to form trains and to say what
// a run will cost; never to decide what runs.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const FILE = fileURLToPath(new URL('../affected-timings.json', import.meta.url));
// The packages `make test-go` runs in parts (factory/bin/split-go-test.py).
const SPLIT = ['internal/directory/inventory', 'internal/directory/sync'];
const PARTS = 3;
const P = 3; // `go test -p` for the other packages
const BUILD_MINUTES = 1; // compiling the test binaries
const SETUP_MINUTES = 0.5; // worktree, trial merge, make

export function readTimings(file = FILE) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return { jobs: {}, static: {}, packages: {} }; }
}

function goMinutes(timings, packages, only) {
  const secs = (d) => timings.packages[d] ?? 5;
  const split = packages.filter((d) => SPLIT.includes(d));
  const rest = packages.filter((d) => !SPLIT.includes(d)).map(secs);
  const parts = split.reduce((a, d) => a + secs(d), 0) / PARTS;
  const others = Math.max(rest.reduce((a, b) => a + b, 0) / P, ...rest, 0);
  const singles = Object.values(only).flat().length * 2; // single tests: seconds each, most start a server once
  if (!packages.length && !singles) return 0;
  return (Math.max(parts, others) + singles) / 60 + BUILD_MINUTES;
}

/**
 * @returns {{total: number, go: number}} estimated wall minutes of a gate run of these jobs: make runs `-j` of them side
 *   by side, so no less than the longest one and than all of them shared out.
 */
export function estimateMinutes(timings, jobs, packages, only, vars, slots = 3) {
  const go = jobs.includes('test-go') ? goMinutes(timings, packages, only) : 0;
  const times = jobs.filter((j) => j !== 'test-go').map((j) => {
    const cut = vars.some((v) => timings.static?.[j]?.var === v);
    return cut ? timings.static[j].minutes : timings.jobs[j] ?? 0.5;
  });
  const sum = go + times.reduce((a, b) => a + b, 0);
  return { total: Math.max(go, sum / slots, ...times, 0) + SETUP_MINUTES, go };
}
