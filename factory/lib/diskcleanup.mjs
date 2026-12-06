// Merge plan 5.9: a daily disk cleanup. The Go build caches (the gate's and the workers') and Docker's build cache grow by about
// 25 GB a day with no limit of their own, and the disk filled up more than once. Everything this removes is a cache that is
// rebuilt on demand: Go cache files not used for `go_cache_days` days, and Docker build cache older than `docker_cache_hours`.
// It never touches a volume, an image, a container or a worktree.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { FactoryError } from './errors.mjs';

export const DISK_CLEANUP_DEFAULTS = {
  enabled: false,
  every_hours: 24, // a scheduled run
  trigger_free_gb: 30, // and an extra run, at most hourly, whenever free space is below this
  go_cache_days: 2,
  docker: true,
  docker_cache_hours: 24,
  go_cache_dirs: null, // null: the gate's state/gocache and the Go default cache (GOCACHE, else ~/.cache/go-build)
  timeout_minutes: 20,
};

/** @returns {typeof DISK_CLEANUP_DEFAULTS} */
export function diskCleanupSettings(config) {
  const s = { ...DISK_CLEANUP_DEFAULTS, ...(config.dispatcher?.disk_cleanup ?? {}) };
  if (typeof s.enabled !== 'boolean' || typeof s.docker !== 'boolean') throw new FactoryError('dispatcher.disk_cleanup.enabled and .docker must be true or false');
  for (const k of ['every_hours', 'trigger_free_gb', 'go_cache_days', 'docker_cache_hours', 'timeout_minutes']) {
    if (!Number.isInteger(s[k]) || s[k] < 1) throw new FactoryError(`dispatcher.disk_cleanup.${k} must be a whole number of at least 1`);
  }
  if (s.go_cache_dirs !== null && (!Array.isArray(s.go_cache_dirs) || s.go_cache_dirs.some((d) => typeof d !== 'string' || !path.isAbsolute(d)))) {
    throw new FactoryError('dispatcher.disk_cleanup.go_cache_dirs must be null or a list of absolute paths');
  }
  return s;
}

/** The directories whose old files are removed. A path that is too short to be a cache directory is refused. */
export function goCacheDirs(ctx, settings) {
  const dirs = settings.go_cache_dirs ?? [path.join(ctx.stateDir, 'gocache'), process.env.GOCACHE || path.join(os.homedir(), '.cache', 'go-build')];
  return dirs.map((d) => path.resolve(d)).filter((d) => d.split(path.sep).filter(Boolean).length >= 3);
}

/** The commands one cleanup runs, as argument lists (no shell). */
export function cleanupCommands(ctx, settings) {
  const cmds = goCacheDirs(ctx, settings).map((dir) => ({
    name: `Go cache ${dir}`, argv: ['find', dir, '-type', 'f', '-mtime', `+${settings.go_cache_days - 1}`, '-delete'], onlyIf: dir,
  }));
  if (settings.docker) cmds.push({ name: 'Docker build cache', argv: ['docker', 'builder', 'prune', '-af', '--filter', `until=${settings.docker_cache_hours}h`] });
  return cmds;
}

const file = (ctx) => path.join(ctx.stateDir, 'disk-cleanup.json');

/** When the last cleanup finished (ms since the epoch), or 0. */
export function lastCleanupMs(ctx) {
  try { const v = JSON.parse(fs.readFileSync(file(ctx), 'utf8')).at; return Number.isFinite(v) ? v : 0; } catch { return 0; }
}

function saveCleanup(ctx, record) {
  try {
    const tmp = `${file(ctx)}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(record));
    fs.renameSync(tmp, file(ctx));
  } catch { /* the schedule falls back to the next start */ }
}

const execDefault = (argv, timeoutMs) => new Promise((resolve) => {
  execFile(argv[0], argv.slice(1), { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 }, (err, stdout, stderr) => resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, out: `${stdout}${stderr}`.trim() }));
});

/**
 * Run one cleanup. A command that fails is reported and the next still runs; nothing here throws for a missing docker or directory.
 * @param {object} ctx
 * @param {{now: number, freeBytes: (dir: string) => number|null, exec?: (argv: string[], timeoutMs: number) => Promise<{code: number, out: string}>}} env
 * @returns {Promise<{freedBytes: number|null, failures: string[], ran: string[]}>}
 */
export async function runDiskCleanup(ctx, settings, { now, freeBytes, exec = execDefault }) {
  const before = freeBytes(ctx.stateDir);
  const failures = [];
  const ran = [];
  for (const cmd of cleanupCommands(ctx, settings)) {
    if (cmd.onlyIf && !fs.existsSync(cmd.onlyIf)) continue;
    const r = await exec(cmd.argv, settings.timeout_minutes * 60_000);
    ran.push(cmd.name);
    if (r.code !== 0) failures.push(`${cmd.name}: ${r.out.split('\n').slice(-1)[0].slice(0, 160) || `exit ${r.code}`}`);
  }
  const after = freeBytes(ctx.stateDir);
  const freedBytes = before !== null && after !== null ? after - before : null;
  saveCleanup(ctx, { at: now, freed_bytes: freedBytes, failures });
  return { freedBytes, failures, ran };
}
