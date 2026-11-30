// Process-group signalling: one place that knows a child started with `detached: true` leads its own
// process group (pgid === pid), so `kill(-pid)` reaches everything it spawned (go test, make, docker run…).
// Used by the worker launcher and by the pre-merge gate.

/**
 * Signal a process group. False when no such group exists (already gone).
 * @param {number} pgid the leader's pid
 * @param {NodeJS.Signals|0} signal
 */
export function signalGroup(pgid, signal) {
  if (!Number.isInteger(pgid) || pgid <= 1) return false;
  try {
    process.kill(-pgid, signal);
    return true;
  } catch {
    return false;
  }
}

/** Whether any process is left in the group. @param {number} pgid */
export function groupAlive(pgid) {
  if (!Number.isInteger(pgid) || pgid <= 1) return false;
  try {
    process.kill(-pgid, 0);
    return true;
  } catch (err) {
    return err.code === 'EPERM';
  }
}
