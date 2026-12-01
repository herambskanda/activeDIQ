// The dispatcher singleton: one `factory run` per state directory, enforced with an exclusive lock file
// (`state/dispatcher.lock`, created with O_EXCL, holding the owner's pid and process start time).
// The old check (the pid in dispatcher.json) was a read-then-write race and let two dispatchers run at
// once. A lock is stale when its owner is gone, the pid was reused by another program, or the file is
// an unreadable leftover; a stale lock is reclaimed under a second exclusive guard file. Any failure to
// create or write the lock (a full disk) refuses to start: fail closed.
import fs from 'node:fs';
import path from 'node:path';
import { FactoryError } from './errors.mjs';
import { pidAlive } from './store.mjs';

const EMPTY_GRACE_MS = 10_000; // a lock file with no readable content this young is being written right now
const GUARD_STALE_MS = 30_000;

const lockFile = (ctx) => path.join(ctx.stateDir, 'dispatcher.lock');

/**
 * Start time (clock ticks since boot) and command line of a process, from /proc; null where unreadable.
 * @param {number} pid
 * @returns {{start: string, cmdline: string}|null}
 */
export function processInfo(pid) {
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const start = stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]; // field 22, counted after "(comm) "
    const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').split('\0').join(' ');
    return { start, cmdline };
  } catch {
    return null;
  }
}

/**
 * Whether `owner` is still the process that took the lock: alive, started when it said, and a
 * `factory run` (not an unrelated program that got the pid after a reboot or a crash). Without /proc
 * it falls back to "alive".
 * @param {{pid: number, start?: string|null}} owner
 */
export function isLiveDispatcher(owner) {
  if (!pidAlive(owner.pid)) return false;
  const info = processInfo(owner.pid);
  if (!info) return !fs.existsSync('/proc/self'); // alive but unreadable: only trust that where there is no /proc
  if (owner.start && info.start !== owner.start) return false;
  return /(^|[\s/])factory(\.mjs)?\s/.test(`${info.cmdline} `) && /(^|\s)run(\s|$)/.test(info.cmdline);
}

function readOwner(file) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (err) { if (err.code === 'ENOENT') return { gone: true }; throw err; }
  try {
    const owner = JSON.parse(text);
    if (Number.isInteger(owner?.pid)) return { owner, text };
  } catch { /* unreadable */ }
  let young = true;
  try { young = Date.now() - fs.statSync(file).mtimeMs < EMPTY_GRACE_MS; } catch { /* gone: treated as young; the next round sees it */ }
  return { unreadable: true, young, text };
}

function create(file, ctxPid) {
  const fd = fs.openSync(file, 'wx'); // EEXIST: somebody holds it; anything else (ENOSPC, EACCES…) propagates and refuses
  try {
    const info = processInfo(ctxPid);
    fs.writeSync(fd, JSON.stringify({ pid: ctxPid, start: info?.start ?? null, created: new Date().toISOString() }));
  } catch (err) {
    fs.closeSync(fd);
    fs.rmSync(file, { force: true });
    throw err;
  }
  fs.closeSync(fd);
}

/** Remove `file` only if it still has the content `text` (judged stale), under an exclusive guard. */
function reclaim(file, text) {
  const guard = `${file}.reclaim`;
  try {
    if (Date.now() - fs.statSync(guard).mtimeMs > GUARD_STALE_MS) fs.rmSync(guard, { force: true });
  } catch { /* no guard */ }
  let fd;
  try { fd = fs.openSync(guard, 'wx'); } catch (err) { if (err.code === 'EEXIST') return false; throw err; }
  try {
    if (fs.readFileSync(file, 'utf8') === text) fs.rmSync(file, { force: true });
    return true;
  } catch (err) {
    return err.code === 'ENOENT';
  } finally {
    fs.closeSync(fd);
    fs.rmSync(guard, { force: true });
  }
}

/**
 * Take the dispatcher lock for `pid` (default: this process).
 * @param {object} ctx
 * @param {{pid?: number, isLive?: (owner: {pid: number, start?: string|null}) => boolean}} [opts] isLive is injectable for tests
 * @returns {{file: string, release: () => void}}
 * @throws {FactoryError} a live dispatcher holds it, or the lock cannot be written
 */
export function acquireDispatcherLock(ctx, { pid = process.pid, isLive = isLiveDispatcher } = {}) {
  const file = lockFile(ctx);
  fs.mkdirSync(ctx.stateDir, { recursive: true });
  for (let round = 0; round < 50; round++) {
    try {
      create(file, pid);
      return { file, release: () => releaseDispatcherLock(ctx, pid) };
    } catch (err) {
      if (err.code !== 'EEXIST') throw new FactoryError(`cannot take the dispatcher lock ${file} (${err.code ?? err.message}); not starting a second dispatcher blindly`);
    }
    const held = readOwner(file);
    if (held.gone) continue;
    if (held.owner ? isLive(held.owner) : held.young) {
      throw new FactoryError(`a dispatcher is already running (pid ${held.owner?.pid ?? 'unknown, lock being written'}); lock ${file}`);
    }
    reclaim(file, held.text);
  }
  throw new FactoryError(`could not settle the dispatcher lock ${file}`);
}

/** Remove the lock if it is still ours. */
export function releaseDispatcherLock(ctx, pid = process.pid) {
  const file = lockFile(ctx);
  try {
    if (JSON.parse(fs.readFileSync(file, 'utf8')).pid === pid) fs.rmSync(file, { force: true });
  } catch { /* gone or not ours */ }
}
