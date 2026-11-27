// Merge plan 5.9: the daily disk cleanup removes only old cache files, runs on schedule and when space is low, and never throws.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { cleanupCommands, diskCleanupSettings, goCacheDirs, lastCleanupMs, runDiskCleanup } from '../lib/diskcleanup.mjs';
import { readRecentEvents } from '../lib/store.mjs';
import { makeFactory } from './helpers.mjs';

const DAY = 86_400_000;
function cacheDir() {
  const dir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'dc-')), 'cache', 'go-build');
  fs.mkdirSync(path.join(dir, 'ab'), { recursive: true });
  const put = (name, ageDays) => {
    const f = path.join(dir, 'ab', name);
    fs.writeFileSync(f, 'x');
    const t = new Date(Date.now() - ageDays * DAY);
    fs.utimesSync(f, t, t);
    return f;
  };
  return { dir, put, cleanup: () => fs.rmSync(path.dirname(path.dirname(dir)), { recursive: true, force: true }) };
}
const settings = (c, extra = {}) => diskCleanupSettings({ dispatcher: { disk_cleanup: { enabled: true, docker: false, go_cache_dirs: [c.dir], ...extra } } });

test('old Go cache files are removed, recent ones stay, and the directory itself stays', async () => {
  const f = makeFactory(); const c = cacheDir();
  try {
    const old = c.put('old', 3); const edge = c.put('edge', 2.5); const fresh = c.put('fresh', 0.5); const young = c.put('young', 1.5);
    const r = await runDiskCleanup(f.ctx, settings(c, { go_cache_days: 2 }), { now: Date.now(), freeBytes: () => 1000 });
    assert.deepEqual([old, edge, fresh, young].map((p) => fs.existsSync(p)), [false, false, true, true]);
    assert.ok(fs.existsSync(c.dir));
    assert.deepEqual(r.failures, []);
    assert.ok(lastCleanupMs(f.ctx) > 0, 'the run is recorded');
  } finally { c.cleanup(); f.cleanup(); }
});

test('the commands are plain argument lists, Docker only prunes build cache, and a path that is too short is refused', () => {
  const f = makeFactory();
  try {
    const s = diskCleanupSettings({ dispatcher: { disk_cleanup: { enabled: true, go_cache_dirs: ['/', '/tmp', '/home/khushi/.cache/go-build'], docker_cache_hours: 12 } } });
    assert.deepEqual(goCacheDirs(f.ctx, s), ['/home/khushi/.cache/go-build']);
    const cmds = cleanupCommands(f.ctx, s).map((x) => x.argv);
    assert.deepEqual(cmds[0], ['find', '/home/khushi/.cache/go-build', '-type', 'f', '-mtime', '+1', '-delete']);
    assert.deepEqual(cmds.at(-1), ['docker', 'builder', 'prune', '-af', '--filter', 'until=12h']);
    assert.ok(cmds.flat().every((a) => !/volume|image|container|worktree|rm\b/.test(a)), 'nothing but caches');
    assert.deepEqual(cleanupCommands(f.ctx, { ...s, docker: false }).map((x) => x.argv[0]), ['find']);
  } finally { f.cleanup(); }
});

test('a failing step is reported and the next one still runs', async () => {
  const f = makeFactory(); const c = cacheDir();
  try {
    const ran = [];
    const exec = async (argv) => { ran.push(argv[0]); return argv[0] === 'find' ? { code: 1, out: 'find: boom' } : { code: 0, out: '' }; };
    const r = await runDiskCleanup(f.ctx, settings(c, { docker: true }), { now: 1, freeBytes: () => null, exec });
    assert.deepEqual(ran, ['find', 'docker']);
    assert.equal(r.failures.length, 1);
    assert.match(r.failures[0], /boom/);
    assert.equal(r.freedBytes, null);
  } finally { c.cleanup(); f.cleanup(); }
});

test('the settings are validated and off by default', () => {
  assert.equal(diskCleanupSettings({ dispatcher: {} }).enabled, false);
  for (const bad of [{ every_hours: 0 }, { go_cache_days: 1.5 }, { docker: 'yes' }, { go_cache_dirs: ['relative/dir'] }, { enabled: 1 }]) {
    assert.throws(() => diskCleanupSettings({ dispatcher: { disk_cleanup: bad } }), /disk_cleanup/, JSON.stringify(bad));
  }
});

test('the dispatcher cleans once a day, again when space is low (at most hourly), and not when it is off', async () => {
  const f = makeFactory({ config: (cfg) => { cfg.dispatcher.disk_cleanup = { enabled: true, docker: true, trigger_free_gb: 30 }; } });
  try {
    const d = new Dispatcher(f.ctx); d.shared = false;
    let free = 100 * 1024 ** 3; let calls = 0;
    d.diskFree = () => free; d.execCleanup = async () => { calls++; return { code: 0, out: '' }; };
    const events = () => readRecentEvents(f.ctx, 50).map((e) => e.text).filter((x) => /disk cleanup/.test(x));
    fs.writeFileSync(path.join(f.ctx.stateDir, 'disk-cleanup.json'), JSON.stringify({ at: f.ctx.now().getTime() - 2 * DAY }));
    await d.maybeCleanDisk(); await d.cleanupIdle();
    assert.equal(events().length, 1, 'a run is due: the last one was two days ago');
    assert.match(events()[0], /daily/);
    assert.equal(lastCleanupMs(f.ctx), f.ctx.now().getTime(), 'and it is recorded');
    const first = calls;
    await d.maybeCleanDisk(); await d.cleanupIdle();
    assert.equal(calls, first, 'not again the same day');
    free = 10 * 1024 ** 3;
    await d.maybeCleanDisk(); await d.cleanupIdle();
    assert.equal(events().length, 1, 'low space right after a cleanup waits an hour');
    const base = f.ctx.now().getTime();
    f.ctx.now = () => new Date(base + 61 * 60_000);
    await d.maybeCleanDisk(); await d.cleanupIdle();
    assert.equal(events().length, 2, 'low space triggers an extra run an hour later');
    assert.match(events()[0], /free space was 10\.0 GB/);
    const second = calls;
    await d.maybeCleanDisk(); await d.cleanupIdle();
    assert.equal(calls, second, 'but not more than once an hour');
  } finally { f.cleanup(); }
  const off = makeFactory({ config: (cfg) => { delete cfg.dispatcher.disk_cleanup; } });
  try {
    const d = new Dispatcher(off.ctx); d.shared = false; d.diskFree = () => 1;
    await d.maybeCleanDisk();
    assert.equal(d.cleanupRun, null, 'off unless enabled');
  } finally { off.cleanup(); }
});
