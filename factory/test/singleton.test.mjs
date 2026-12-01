// Step 1b: one dispatcher at a time (exclusive lock file), stale gate children are only those of dead
// processes, `factory restart` waits for a gate in flight unless forced, and a passed gate never starts
// its merge over uncommitted tracked changes in the shared checkout.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { acquireDispatcherLock, isLiveDispatcher, processInfo, releaseDispatcherLock } from '../lib/singleton.mjs';
import { scratchOwner, stopStaleGateChildren } from '../lib/reload.mjs';
import { scratchRoot } from '../lib/premerge.mjs';
import { restart } from '../lib/lifecycle.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { listEntities, pidAlive, readDispatcherState, readMergeDrain, readRecentEvents, setMergeDrain, updateDispatcherState } from '../lib/store.mjs';
import { FACTORY_BIN, commitAll, git, initRepo, makeFactory, makeLiveFactory, ticketInput, waitFor } from './helpers.mjs';

const sleeper = () => spawn('sleep', ['120'], { stdio: 'ignore', detached: true });
const kill = (child) => { try { process.kill(child.pid, 'SIGKILL'); } catch { /* gone */ } };
const events = (ctx) => readRecentEvents(ctx, 200).map((e) => e.text);
const lockPath = (ctx) => path.join(ctx.stateDir, 'dispatcher.lock');
const alwaysLive = () => true;
const deadPid = () => { const r = spawnSync('true'); return r.pid; };

// ---- 1. the singleton lock -------------------------------------------------------------------------------------

test('a second dispatcher is refused while the first holds the lock, and nothing is touched', () => {
  const f = makeFactory();
  const holder = sleeper();
  try {
    const first = acquireDispatcherLock(f.ctx, { pid: holder.pid, isLive: alwaysLive });
    const before = fs.readFileSync(first.file, 'utf8');
    assert.throws(() => acquireDispatcherLock(f.ctx, { pid: process.pid, isLive: alwaysLive }), /a dispatcher is already running \(pid \d+\)/);
    assert.equal(fs.readFileSync(first.file, 'utf8'), before);
    releaseDispatcherLock(f.ctx, process.pid);
    assert.equal(fs.existsSync(first.file), true, 'only the owner releases: this process is not the holder');
    first.release();
    assert.equal(fs.existsSync(first.file), false);
  } finally { kill(holder); f.cleanup(); }
});

test('a stale lock is reclaimed: dead owner, reused pid, old garbage; a fresh half-written one is respected', () => {
  const f = makeFactory();
  const stranger = sleeper();
  try {
    fs.writeFileSync(lockPath(f.ctx), JSON.stringify({ pid: deadPid(), start: '1' }));
    acquireDispatcherLock(f.ctx).release();
    // the pid is alive but is not a `factory run` (the real liveness test): reclaimed
    fs.writeFileSync(lockPath(f.ctx), JSON.stringify({ pid: stranger.pid, start: '1' }));
    assert.equal(isLiveDispatcher({ pid: stranger.pid, start: '1' }), false);
    acquireDispatcherLock(f.ctx).release();
    // unreadable and old
    fs.writeFileSync(lockPath(f.ctx), '');
    const old = new Date(Date.now() - 60_000);
    fs.utimesSync(lockPath(f.ctx), old, old);
    acquireDispatcherLock(f.ctx).release();
    // unreadable but just written: somebody is mid-write, so refuse
    fs.writeFileSync(lockPath(f.ctx), '');
    assert.throws(() => acquireDispatcherLock(f.ctx), /already running/);
  } finally { kill(stranger); f.cleanup(); }
});

test('a lock that cannot be written refuses to start (fail closed, as on a full disk)', { skip: process.getuid?.() === 0 }, () => {
  const f = makeFactory();
  try {
    fs.chmodSync(f.ctx.stateDir, 0o500);
    assert.throws(() => acquireDispatcherLock(f.ctx), /cannot take the dispatcher lock/);
  } finally { fs.chmodSync(f.ctx.stateDir, 0o700); f.cleanup(); }
});

test('eight processes racing for the lock: exactly one wins', { timeout: 60_000 }, async () => {
  const f = makeFactory();
  try {
    const script = path.join(f.root, 'racer.mjs');
    fs.writeFileSync(script, `
      import { acquireDispatcherLock } from ${JSON.stringify(path.resolve('factory/lib/singleton.mjs'))};
      import { pidAlive } from ${JSON.stringify(path.resolve('factory/lib/store.mjs'))};
      try { acquireDispatcherLock({ stateDir: ${JSON.stringify(f.ctx.stateDir)} }, { isLive: (o) => pidAlive(o.pid) }); console.log('WON'); setTimeout(() => {}, 3000); }
      catch (e) { console.log('LOST'); }
    `);
    const outs = await Promise.all(Array.from({ length: 8 }, () => new Promise((resolve) => {
      const c = spawn(process.execPath, [script], { stdio: ['ignore', 'pipe', 'inherit'] });
      let out = '';
      c.stdout.on('data', (d) => { out += d; });
      c.on('close', () => resolve(out.trim()));
    })));
    assert.equal(outs.filter((o) => o === 'WON').length, 1, outs.join(','));
  } finally { f.cleanup(); }
});

const spawnOpts = (f) => ({ cwd: f.root, env: { ...process.env, FACTORY_HOME: f.home }, stdio: 'ignore', detached: true });

test('real processes: a second `factory run` exits with a message while one lives, even if dispatcher.json forgot its pid; the lock moves to the successor on a reload', { timeout: 90_000 }, async () => {
  const f = makeLiveFactory({ config: (c) => { c.dispatcher.tick_seconds = 1; c.dispatcher.poll_seconds = 0.2; } });
  initRepo(f.root);
  const pids = [];
  try {
    const first = spawn(process.execPath, [FACTORY_BIN, 'run'], spawnOpts(f));
    pids.push(first.pid);
    await waitFor(() => readDispatcherState(f.ctx).pid === first.pid && fs.existsSync(lockPath(f.ctx)), { what: 'first dispatcher up' });
    updateDispatcherState(f.ctx, { pid: null }); // what the old pid check relied on is gone: only the lock stands
    const second = spawnSync(process.execPath, [FACTORY_BIN, 'run'], { cwd: f.root, env: { ...process.env, FACTORY_HOME: f.home }, encoding: 'utf8', timeout: 30_000 });
    assert.notEqual(second.status, 0);
    assert.match(second.stderr + second.stdout, /a dispatcher is already running \(pid \d+\); lock .*dispatcher\.lock/);
    assert.equal(pidAlive(first.pid), true);
    assert.equal(JSON.parse(fs.readFileSync(lockPath(f.ctx), 'utf8')).pid, first.pid, 'the lock is still the first one\'s');

    updateDispatcherState(f.ctx, { pid: first.pid });
    const result = await restart(f.ctx, FACTORY_BIN); // nothing in flight: no wait
    pids.push(result.dispatcher.pid);
    await waitFor(() => !pidAlive(first.pid), { what: 'first gone' });
    await waitFor(() => JSON.parse(fs.readFileSync(lockPath(f.ctx), 'utf8')).pid === result.dispatcher.pid, { what: 'the lock is the successor\'s' });
    assert.equal(pidAlive(result.dispatcher.pid), true);
    const third = spawnSync(process.execPath, [FACTORY_BIN, 'run'], { cwd: f.root, env: { ...process.env, FACTORY_HOME: f.home }, encoding: 'utf8', timeout: 30_000 });
    assert.match(third.stderr + third.stdout, /already running/);
  } finally {
    for (const pid of pids) { try { process.kill(pid, 'SIGKILL'); } catch { /* gone */ } }
    f.cleanup();
  }
});

// ---- 2. stale gate children -------------------------------------------------------------------------------------

test('scratchOwner reads the pid out of a run tag', () => {
  assert.equal(scratchOwner('cand-T-0123-4242-deadbeef'), 4242);
  assert.equal(scratchOwner('base-0123456789ab-77-0a1b2c3d'), 77);
  assert.equal(scratchOwner('cand-T-0001'), null);
  assert.equal(scratchOwner('shadow-T-0123-4242-deadbeef'), 4242);
  assert.equal(scratchOwner('shadow-T-0123-deadbeef'), null);
  assert.equal(scratchOwner('cand-T-1555-6b58476e'), null, 'an older name: 1555 is the ticket');
  assert.equal(scratchOwner('cand-train-T-1421+T-2530-3751364-bfce9297'), 3751364);
  assert.equal(scratchOwner('cand-train-T-1176+T-1239-1329477-eaa21586.stopped'), null);
});

test('stopStaleGateChildren leaves the gate of a live dispatcher alone and stops those of dead or unknown owners', { skip: !fs.existsSync('/proc') }, async () => {
  const f = makeFactory();
  const liveOwner = sleeper();
  const procs = [];
  const sent = [];
  try {
    const dead = deadPid();
    const mk = async (name) => {
      const dir = path.join(scratchRoot(f.ctx), name);
      fs.mkdirSync(dir, { recursive: true });
      const p = spawn('sleep', ['120'], { cwd: dir, stdio: 'ignore', detached: true });
      procs.push(p);
      await waitFor(() => { try { return fs.readlinkSync(`/proc/${p.pid}/cwd`) === fs.realpathSync(dir); } catch { return false; } });
      return p;
    };
    const live = await mk(`cand-T-0001-${liveOwner.pid}-deadbeef`);
    const orphan = await mk(`cand-T-0002-${dead}-deadbeef`);
    const untagged = await mk('cand-T-0003');
    const oldStyle = await mk(`cand-T-${liveOwner.pid}-6b58476e`); // a ticket number that happens to be a live pid: not an owner
    const found = await stopStaleGateChildren(f.ctx, { graceMs: 0, owns: (pid) => pid === liveOwner.pid, kill: (pid, sig) => { sent.push([pid, sig]); throw new Error('injected: nothing is signalled'); } });
    assert.deepEqual(found.sort(), [orphan.pid, untagged.pid, oldStyle.pid].sort());
    assert.equal(sent.some(([pid]) => Math.abs(pid) === live.pid), false, 'the live dispatcher\'s gate was not signalled');
    assert.equal(sent.some(([pid]) => Math.abs(pid) === orphan.pid), true);
  } finally { for (const p of procs) kill(p); kill(liveOwner); f.cleanup(); }
});

// ---- 3. factory restart ---------------------------------------------------------------------------------------

function restartRig() {
  const f = makeFactory();
  const dispatcher = sleeper();
  const successor = sleeper();
  const signals = [];
  const gates = [{ tickets: ['T-0100'], started_at: 'x' }];
  fs.writeFileSync(path.join(f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: dispatcher.pid, merge_gates: gates }));
  const signal = (pid, sig) => {
    signals.push([pid, sig]);
    fs.writeFileSync(path.join(f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: successor.pid, merge_gates: [] }));
  };
  return { f, dispatcher, successor, signals, signal, cleanup: () => { kill(dispatcher); kill(successor); f.cleanup(); } };
}

test('restart waits while a merge gate is in flight, then signals once it ends', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    const told = [];
    setTimeout(() => fs.writeFileSync(path.join(r.f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: r.dispatcher.pid, merge_gates: [] })), 1500);
    const result = await restart(r.f.ctx, FACTORY_BIN, { signal: r.signal, onWait: (t) => told.push(t), waitMs: 20_000 });
    assert.deepEqual(told, [['T-0100']]);
    assert.deepEqual(r.signals, [[r.dispatcher.pid, 'SIGUSR2']]);
    assert.equal(result.dispatcher.pid, r.successor.pid);
  } finally { r.cleanup(); }
});

test('restart gives up after the bounded wait with a clear message and signals nothing', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    await assert.rejects(() => restart(r.f.ctx, FACTORY_BIN, { signal: r.signal, waitMs: 1200 }), /not restarting: a merge gate is still in flight \(T-0100\).*--force/);
    assert.deepEqual(r.signals, []);
  } finally { r.cleanup(); }
});

test('restart --force signals at once, gate in flight or not', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    const told = [];
    const t0 = Date.now();
    await restart(r.f.ctx, FACTORY_BIN, { signal: r.signal, force: true, onWait: (t) => told.push(t) });
    assert.deepEqual(r.signals, [[r.dispatcher.pid, 'SIGUSR2']]);
    assert.deepEqual(told, []);
    assert.ok(Date.now() - t0 < 5000);
  } finally { r.cleanup(); }
});

test('a dispatcher starts with no gate lanes recorded, so a crashed predecessor\'s list cannot stall a restart', async () => {
  const f = makeFactory();
  initRepo(f.root);
  try {
    updateDispatcherState(f.ctx, { merge_gates: [{ tickets: ['T-9'], started_at: 'x' }], pid: deadPid() });
    const d = new Dispatcher(f.ctx);
    const run = d.run();
    await waitFor(() => readDispatcherState(f.ctx).pid === process.pid, { what: 'started' });
    assert.deepEqual(readDispatcherState(f.ctx).merge_gates, []);
    d.stop();
    await run;
    assert.equal(fs.existsSync(lockPath(f.ctx)), false, 'released on a normal exit');
  } finally { f.cleanup(); }
});

// ---- 4. a dirty shared checkout ---------------------------------------------------------------------------------

async function finished(f, title, touch = null) {
  const t = createTicket(f.ctx, ticketInput({ title, priority: 'P1', status: 'ready' }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  fs.writeFileSync(path.join(wt.path, touch ?? `work-${t.id}.txt`), 'work\n');
  commitAll(wt.path, `work ${t.id}`);
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  return t;
}
const mergedTicket = (f, t) => Boolean(listEntities(f.ctx, 'tickets').find((x) => x.id === t.id).links.merged);

function dirtyRig() {
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['true'], timeout_minutes: 5 }; } });
  initRepo(f.root);
  const d = new Dispatcher(f.ctx);
  d.dirtyRetryMs = 40;
  d.dirtyAlertAfter = 4;
  let runs = 0;
  const mainAt = git(f.root, 'rev-parse', 'main');
  d.runGate = async () => { runs++; return { status: 'pass', mode: 'green', findings: [], summary: 'stubbed', mainSha: mainAt }; };
  return { f, d, runs: () => runs };
}

for (const [label, dirty] of [
  ['an unstaged edit', (root) => fs.writeFileSync(path.join(root, 'README.md'), '# edited by somebody\n')],
  ['a staged edit', (root) => { fs.writeFileSync(path.join(root, 'README.md'), '# staged by somebody\n'); git(root, 'add', 'README.md'); }],
]) {
  test(`${label} in the shared checkout blocks the merge, keeps the verdict, alerts once, and lands when it is cleaned`, async () => {
    const { f, d, runs } = dirtyRig();
    try {
      const t = await finished(f, 'blocked by a dirty checkout', 'README.md');
      dirty(f.root);
      const edited = fs.readFileSync(path.join(f.root, 'README.md'), 'utf8');
      const done = d.gateGroup([t], undefined);
      await waitFor(() => listEntities(f.ctx, 'actions').length === 1, { what: 'the alert' });
      await new Promise((r) => { setTimeout(r, 300); }); // many more retries: still one event and one alert
      assert.equal(mergedTicket(f, t), false, 'not merged while dirty');
      assert.equal(fs.readFileSync(path.join(f.root, 'README.md'), 'utf8'), edited, 'the edit is untouched');
      const blocked = events(f.ctx).filter((e) => /blocks the merge \(README\.md\)/.test(e));
      assert.equal(blocked.length, 1, blocked.join('\n'));
      assert.equal(listEntities(f.ctx, 'actions').length, 1);
      assert.match(listEntities(f.ctx, 'actions')[0].detail, /README\.md/);
      git(f.root, 'checkout', 'HEAD', '--', 'README.md');
      await done;
      assert.equal(mergedTicket(f, t), true, 'merged once clean');
      assert.equal(runs(), 1, 'the passed verdict was kept: the gate did not run again');
      assert.equal(listEntities(f.ctx, 'actions').length, 1);
    } finally { f.cleanup(); }
  });
}

test('a dirty checkout and a gate that is aborted: nothing merged, nothing discarded', async () => {
  const { f, d } = dirtyRig();
  try {
    const t = await finished(f, 'aborted while waiting', 'README.md');
    fs.writeFileSync(path.join(f.root, 'README.md'), '# mine\n');
    const ac = new AbortController();
    const done = d.gateGroup([t], ac.signal);
    await waitFor(() => events(f.ctx).some((e) => /blocks the merge/.test(e)), { what: 'blocked' });
    ac.abort();
    await done;
    assert.equal(mergedTicket(f, t), false);
    assert.equal(fs.readFileSync(path.join(f.root, 'README.md'), 'utf8'), '# mine\n');
  } finally { f.cleanup(); }
});

// ---- review round: scope of the dirty rule, git failures, mid-merge, per-lane streaks -------------------------------

test('dirt in a file the merge does not write neither blocks it nor alerts', async () => {
  const { f, d } = dirtyRig();
  try {
    const t = await finished(f, 'unrelated dirt'); // the branch adds work-<id>.txt only
    fs.writeFileSync(path.join(f.root, 'README.md'), '# a docs worker is editing this\n');
    await d.gateGroup([t], undefined);
    assert.equal(mergedTicket(f, t), true);
    assert.equal(fs.readFileSync(path.join(f.root, 'README.md'), 'utf8'), '# a docs worker is editing this\n');
    assert.equal(events(f.ctx).some((e) => /blocks the merge/.test(e)), false);
    assert.equal(listEntities(f.ctx, 'actions').length, 0);
  } finally { f.cleanup(); }
});

test('a merge already in progress in the shared checkout blocks the merge until it is over; the verdict survives', async () => {
  const { f, d, runs } = dirtyRig();
  try {
    const t = await finished(f, 'mid-merge');
    const mergeHead = path.join(f.root, '.git', 'MERGE_HEAD');
    fs.writeFileSync(mergeHead, `${git(f.root, 'rev-parse', 'HEAD')}\n`);
    const done = d.gateGroup([t], undefined);
    await waitFor(() => events(f.ctx).some((e) => /blocks the merge \(merge in progress\)/.test(e)), { what: 'blocked by the merge in progress' });
    assert.equal(mergedTicket(f, t), false);
    fs.rmSync(mergeHead);
    await done;
    assert.equal(mergedTicket(f, t), true);
    assert.equal(runs(), 1);
  } finally { f.cleanup(); }
});

test('git failing while checking the checkout is a blocker, not an exception: one event, retry, verdict kept', async () => {
  const { f, d, runs } = dirtyRig();
  try {
    const t = await finished(f, 'git broken');
    const gitDir = path.join(f.root, '.git');
    const stash = `${gitDir}.away`;
    const stub = d.runGate;
    d.runGate = async (...args) => { const v = await stub(...args); fs.renameSync(gitDir, stash); return v; };
    const done = d.gateGroup([t], undefined);
    await waitFor(() => events(f.ctx).some((e) => /cannot tell/.test(e)), { what: 'the blocker' });
    await new Promise((r) => { setTimeout(r, 200); });
    assert.equal(events(f.ctx).filter((e) => /cannot tell/.test(e)).length, 1);
    fs.renameSync(stash, gitDir);
    await done;
    assert.equal(mergedTicket(f, t), true);
    assert.equal(runs(), 1);
  } finally { f.cleanup(); }
});

test('streaks are per lane: ten ungated tickets do not alert, and a clean ungated check does not end a gated lane\'s streak', () => {
  const f = makeFactory();
  try {
    const d = new Dispatcher(f.ctx);
    d.dirtyAlertAfter = 3;
    d.noteCheckout('T-1+T-2', ['a.go'], 'T-1, T-2');
    d.noteCheckout('T-1+T-2', ['a.go'], 'T-1, T-2');
    for (let i = 0; i < 10; i++) d.noteCheckout(`T-${100 + i}`, ['b.go'], `T-${100 + i}`); // one blocked check each
    d.noteCheckout('T-300', [], 'T-300'); // a clean check elsewhere
    assert.equal(listEntities(f.ctx, 'actions').length, 0);
    d.noteCheckout('T-1+T-2', ['a.go'], 'T-1, T-2'); // the lane's third in a row
    assert.equal(listEntities(f.ctx, 'actions').length, 1);
    d.noteCheckout('T-1+T-2', ['a.go'], 'T-1, T-2');
    assert.equal(listEntities(f.ctx, 'actions').length, 1, 'once per streak');
  } finally { f.cleanup(); }
});

// ---- review round: lock identity, handover from a lock-less predecessor, a lost race -------------------------------------

test('matching start ticks keep a lock live whatever the command line says; a different start or no start and a foreign command line do not', { skip: !fs.existsSync('/proc') }, () => {
  const p = sleeper();
  try {
    const { start } = processInfo(p.pid);
    assert.equal(isLiveDispatcher({ pid: p.pid, start }), true);
    assert.equal(isLiveDispatcher({ pid: p.pid, start: String(Number(start) + 1) }), false);
    assert.equal(isLiveDispatcher({ pid: p.pid, start: null }), false);
  } finally { kill(p); }
});

test('reclaim rounds pause when the guard is busy, and give up with a message instead of spinning', () => {
  const f = makeFactory();
  try {
    fs.writeFileSync(lockPath(f.ctx), JSON.stringify({ pid: deadPid(), start: '1' }));
    fs.writeFileSync(`${lockPath(f.ctx)}.reclaim`, '');
    const t0 = Date.now();
    assert.throws(() => acquireDispatcherLock(f.ctx, { rounds: 4, pauseMs: 60 }), /could not settle/);
    assert.ok(Date.now() - t0 >= 180, `paused between rounds (${Date.now() - t0} ms)`);
  } finally { f.cleanup(); }
});

function liveRun(f, replaces) {
  return spawn(process.execPath, [FACTORY_BIN, 'run'], { ...spawnOpts(f), env: { ...process.env, FACTORY_HOME: f.home, ...(replaces ? { FACTORY_REPLACES: String(replaces) } : {}) } });
}

test('real processes: a successor of a predecessor that holds no lock (started before this change) takes over once it is gone', { timeout: 60_000 }, async () => {
  const f = makeLiveFactory({ config: (c) => { c.dispatcher.tick_seconds = 1; c.dispatcher.poll_seconds = 0.2; } });
  initRepo(f.root);
  const predecessor = sleeper();
  let successor;
  try {
    updateDispatcherState(f.ctx, { pid: predecessor.pid });
    successor = liveRun(f, predecessor.pid);
    await waitFor(() => readDispatcherState(f.ctx).successor_ready === successor.pid, { what: 'the successor announces itself' });
    assert.equal(fs.existsSync(lockPath(f.ctx)), false, 'it waits for the predecessor before taking the lock');
    kill(predecessor);
    await waitFor(() => readDispatcherState(f.ctx).pid === successor.pid && fs.existsSync(lockPath(f.ctx)), { what: 'the successor took over' });
    assert.equal(JSON.parse(fs.readFileSync(lockPath(f.ctx), 'utf8')).pid, successor.pid);
  } finally { kill(predecessor); if (successor) kill(successor); f.cleanup(); }
});

test('real processes: a successor that loses the lock to somebody else exits with a message and does not run', { timeout: 60_000 }, async () => {
  const f = makeLiveFactory({ config: (c) => { c.dispatcher.tick_seconds = 1; } });
  initRepo(f.root);
  const predecessor = sleeper();
  const rival = sleeper();
  let successor;
  try {
    updateDispatcherState(f.ctx, { pid: predecessor.pid });
    successor = liveRun(f, predecessor.pid);
    await waitFor(() => readDispatcherState(f.ctx).successor_ready === successor.pid, { what: 'announced' });
    fs.writeFileSync(lockPath(f.ctx), JSON.stringify({ pid: rival.pid, start: processInfo(rival.pid).start })); // a live holder appears
    kill(predecessor);
    await waitFor(() => !pidAlive(successor.pid), { what: 'the successor gives up' });
    assert.equal(JSON.parse(fs.readFileSync(lockPath(f.ctx), 'utf8')).pid, rival.pid, 'the rival keeps the lock');
    assert.notEqual(readDispatcherState(f.ctx).pid, successor.pid);
  } finally { kill(predecessor); kill(rival); if (successor) kill(successor); f.cleanup(); }
});

test('a second `factory run --once` is refused while the dispatcher lock is live', async () => {
  const f = makeFactory();
  initRepo(f.root);
  const holder = sleeper();
  try {
    fs.writeFileSync(lockPath(f.ctx), JSON.stringify({ pid: holder.pid, start: processInfo(holder.pid).start }));
    await assert.rejects(() => new Dispatcher(f.ctx).run({ once: true }), /already running/);
  } finally { kill(holder); f.cleanup(); }
});

// ---- review round: restart ---------------------------------------------------------------------------------------

const drainFile = (ctx) => path.join(ctx.stateDir, 'merge-drain.json');

test('a waiting restart holds a self-ending drain while it waits and lets go on success', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    let during = null;
    setTimeout(() => { during = readMergeDrain(r.f.ctx); fs.writeFileSync(path.join(r.f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: r.dispatcher.pid, merge_gates: [] })); }, 1200);
    await restart(r.f.ctx, FACTORY_BIN, { signal: r.signal, waitMs: 20_000 });
    assert.equal(during.on, true);
    assert.equal(during.reason, 'restart waiting for the gate');
    assert.ok(Date.parse(during.until) > r.f.ctx.now().getTime(), 'it ends by itself');
    assert.equal(readMergeDrain(r.f.ctx).on, false, 'released after the handover');
  } finally { r.cleanup(); }
});

test('the drain is released on a timeout and when the signal fails, and a drain somebody else set is never released', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    await assert.rejects(() => restart(r.f.ctx, FACTORY_BIN, { signal: r.signal, waitMs: 1200 }), /not restarting/);
    assert.equal(readMergeDrain(r.f.ctx).on, false, 'released after the timeout');
    fs.writeFileSync(path.join(r.f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: r.dispatcher.pid, merge_gates: [] }));
    fs.writeFileSync(path.join(r.f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: r.dispatcher.pid, merge_gates: [{ tickets: ['T-1'] }] }));
    setTimeout(() => fs.writeFileSync(path.join(r.f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: r.dispatcher.pid, merge_gates: [] })), 1200);
    await assert.rejects(() => restart(r.f.ctx, FACTORY_BIN, { waitMs: 20_000, signal: () => { throw new Error('boom'); } }), /boom/);
    assert.equal(readMergeDrain(r.f.ctx).on, false, 'released after an error');

    fs.writeFileSync(path.join(r.f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: r.dispatcher.pid, merge_gates: [{ tickets: ['T-1'] }] }));
    setMergeDrain(r.f.ctx, { on: true, minutes: 30, reason: 'hand merge', by: 'someone' });
    await assert.rejects(() => restart(r.f.ctx, FACTORY_BIN, { signal: r.signal, waitMs: 1200 }), /not restarting/);
    const kept = readMergeDrain(r.f.ctx);
    assert.deepEqual([kept.on, kept.by, kept.reason], [true, 'someone', 'hand merge']);
  } finally { r.cleanup(); }
});

test('the dispatcher dying during the wait: no signal to a dead pid, the not-running path is taken', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    setTimeout(() => kill(r.dispatcher), 1200);
    const result = await restart(r.f.ctx, FACTORY_BIN, { signal: r.signal, waitMs: 20_000 });
    assert.deepEqual(r.signals, []);
    assert.equal(result.dispatcher, null);
    assert.equal(readMergeDrain(r.f.ctx).on, false);
  } finally { r.cleanup(); }
});

test('an old dispatcher killed by the signal while a successor is coming up: restart waits for it and starts no third one', { timeout: 40_000 }, async () => {
  const r = restartRig();
  try {
    const signal = (pid) => {
      r.signals.push([pid, 'SIGUSR2']);
      kill(r.dispatcher);
      fs.writeFileSync(path.join(r.f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: r.dispatcher.pid, merge_gates: [], successor_ready: r.successor.pid }));
      setTimeout(() => fs.writeFileSync(path.join(r.f.ctx.stateDir, 'dispatcher.json'), JSON.stringify({ pid: r.successor.pid, merge_gates: [] })), 9000);
    };
    const result = await restart(r.f.ctx, FACTORY_BIN, { force: true, signal, timeoutMs: 30_000 });
    assert.equal(result.legacy, false);
    assert.equal(result.dispatcher.pid, r.successor.pid);
  } finally { r.cleanup(); }
});

test('a scratch dir whose owner pid is alive but is not a factory process (a reused pid) is stale', { skip: !fs.existsSync('/proc') }, async () => {
  const f = makeFactory();
  const stranger = sleeper();
  let p;
  try {
    const dir = path.join(scratchRoot(f.ctx), `cand-T-0009-${stranger.pid}-deadbeef`);
    fs.mkdirSync(dir, { recursive: true });
    p = spawn('sleep', ['120'], { cwd: dir, stdio: 'ignore', detached: true });
    await waitFor(() => { try { return fs.readlinkSync(`/proc/${p.pid}/cwd`) === fs.realpathSync(dir); } catch { return false; } });
    const found = await stopStaleGateChildren(f.ctx, { graceMs: 0, kill: () => { throw new Error('injected'); } });
    assert.deepEqual(found, [p.pid]);
  } finally { if (p) kill(p); kill(stranger); f.cleanup(); }
});

// ---- review round 3: a short, renewed drain; renames ----------------------------------------------------------

const gatesFile = (ctx) => path.join(ctx.stateDir, 'dispatcher.json');
const setGates = (rig, gates) => fs.writeFileSync(gatesFile(rig.f.ctx), JSON.stringify({ pid: rig.dispatcher.pid, merge_gates: gates }));

test('the restart drain is short (10 min), renewed on each poll while waiting, and never renewed or released once somebody else owns the file', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    const seen = {};
    setTimeout(() => { seen.first = readMergeDrain(r.f.ctx); r.f.clock.advance(5 * 60_000); }, 1300);
    setTimeout(() => { seen.renewed = readMergeDrain(r.f.ctx); setMergeDrain(r.f.ctx, { on: true, minutes: 90, reason: 'hand merge', by: 'someone' }); seen.theirs = readMergeDrain(r.f.ctx); }, 2600);
    setTimeout(() => { seen.after = readMergeDrain(r.f.ctx); setGates(r, []); }, 4000);
    await restart(r.f.ctx, FACTORY_BIN, { signal: r.signal, waitMs: 20_000 });
    assert.equal(Date.parse(seen.first.until) - r.f.clock.ms + 5 * 60_000, 10 * 60_000, 'a 10 minute window');
    assert.equal(Date.parse(seen.renewed.until) - r.f.clock.ms, 10 * 60_000, 'pushed out again from the later time');
    assert.equal(seen.after.until, seen.theirs.until, 'their drain was not renewed');
    const end = readMergeDrain(r.f.ctx);
    assert.deepEqual([end.on, end.by, end.reason], [true, 'someone', 'hand merge'], 'and not released');
  } finally { r.cleanup(); }
});

function childRestart(rig) {
  const script = path.join(rig.f.root, 'restart-child.mjs');
  fs.writeFileSync(script, `
    import { openStore } from ${JSON.stringify(path.resolve('factory/lib/store.mjs'))};
    import { restart } from ${JSON.stringify(path.resolve('factory/lib/lifecycle.mjs'))};
    const ctx = openStore(${JSON.stringify(rig.f.home)});
    await restart(ctx, 'x', { waitMs: 60000, onWait: () => console.log('WAITING'), signal: () => {} });
  `);
  const child = spawn(process.execPath, [script], { stdio: ['ignore', 'pipe', 'inherit'] });
  const waiting = new Promise((resolve) => { child.stdout.on('data', (d) => { if (String(d).includes('WAITING')) resolve(); }); });
  const exited = new Promise((resolve) => { child.on('exit', resolve); });
  return { child, waiting, exited };
}

test('a restart that dies without cleanup (SIGKILL) frees merging within the short window', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    const c = childRestart(r);
    await c.waiting;
    const during = readMergeDrain(r.f.ctx);
    assert.equal(during.on, true);
    c.child.kill('SIGKILL');
    await c.exited;
    const soon = new Date(Date.now() + 11 * 60_000);
    assert.equal(readMergeDrain({ ...r.f.ctx, now: () => new Date(Date.now()) }).on, true, 'still on right after the kill');
    assert.equal(readMergeDrain({ stateDir: r.f.ctx.stateDir, now: () => soon }).on, false, 'expired by itself within 11 minutes');
  } finally { r.cleanup(); }
});

test('SIGHUP to a waiting restart releases the drain', { timeout: 30_000 }, async () => {
  const r = restartRig();
  try {
    const c = childRestart(r);
    await c.waiting;
    assert.equal(readMergeDrain(r.f.ctx).on, true);
    c.child.kill('SIGHUP');
    await c.exited;
    assert.equal(readMergeDrain({ stateDir: r.f.ctx.stateDir, now: () => new Date() }).on, false);
  } finally { r.cleanup(); }
});

test('a branch that renames a dirty file blocks the merge on the old name; the verdict survives', { timeout: 60_000 }, async () => {
  const { f, d, runs } = dirtyRig();
  try {
    const t = await finished(f, 'renames README');
    const wt = (await ensureWorktree(f.ctx, t.id)).path;
    git(wt, 'mv', 'README.md', 'DOCS.md');
    commitAll(wt, 'rename readme');
    fs.writeFileSync(path.join(f.root, 'README.md'), '# dirty in the shared checkout\n');
    const done = d.gateGroup([t], undefined);
    await waitFor(() => events(f.ctx).some((e) => /blocks the merge \(README\.md\)/.test(e)), { what: 'blocked on the old name' });
    assert.equal(mergedTicket(f, t), false);
    git(f.root, 'checkout', 'HEAD', '--', 'README.md');
    await done;
    assert.equal(mergedTicket(f, t), true);
    assert.equal(runs(), 1);
  } finally { f.cleanup(); }
});
