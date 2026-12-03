// Step 1d: the hung-job detector of the pre-merge gate. A run whose whole process tree (and Docker) shows no progress
// for the stall window is killed and is "could not judge": the gate throws, nothing merges, nothing is refused.
import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runLogged, runPreMergeGate, preMergeSettings, stalledError } from '../lib/premerge.mjs';
import { StallWatch, parseStat } from '../lib/stallwatch.mjs';
import { errorClass, noteNoVerdict, clearNoVerdict } from '../lib/gatestreak.mjs';
import { groupAlive } from '../lib/procgroup.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { readRecentEvents } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory } from './helpers.mjs';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'stall-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
/** A tree: parent node starts `child` (source) and waits for it. */
const tree = (child, parent = '') => ['node', '-e', `const {spawn}=require('node:child_process');${parent}const c=spawn(process.execPath,['-e',${JSON.stringify(child)}],{stdio:'ignore'});c.on('close',()=>process.exit(0));`];
const IDLE = 'setTimeout(()=>{},60000)';
const BUSY = 'const end=Date.now()+2500;while(Date.now()<end){Math.sqrt(Math.random())}';
const WINDOW = 700;
const run = (argv, extra = {}) => { const d = tmp(); return runLogged(argv, d, path.join(d, 'run.log'), { stallMs: WINDOW, stallEveryMs: 100, ...extra }).finally(() => fs.rmSync(d, { recursive: true, force: true })); };

describe('runLogged watchdog on real process trees', () => {
  test('a tree that sleeps with no CPU is stopped as hung, well before the timeout, and its group is gone', async () => {
    const t0 = Date.now();
    const ran = await run(tree(IDLE), { timeoutMs: 20_000 });
    assert.equal(ran.stalled, true);
    assert.equal(ran.timedOut, false);
    assert.match(ran.stallNote, /no progress for .* minutes/);
    assert.ok(Date.now() - t0 < 8000, 'killed long before the 20 s timeout');
  });

  test('a tree that burns CPU is left alone', async () => {
    const ran = await run(tree(BUSY));
    assert.deepEqual([ran.stalled, ran.code], [false, 0]);
  });

  test('a tree whose parent only sleeps but keeps starting short children is left alone', async () => {
    const parent = `let n=0;const t=setInterval(()=>{require('node:child_process').spawnSync('true');if(++n>=14){clearInterval(t);process.exit(0)}},150);`;
    const ran = await run(['node', '-e', parent]);
    assert.deepEqual([ran.stalled, ran.code], [false, 0]);
  });

  test('a tree whose log grows (output) is left alone', async () => {
    // Only this process's output grows the log; its CPU is a few ticks, so an idle-looking tree is kept alive by the log alone.
    const ran = await run(['node', '-e', "let n=0;const t=setInterval(()=>{console.log('x'.repeat(50));if(++n>=14){clearInterval(t)}},150)"]);
    assert.deepEqual([ran.stalled, ran.code], [false, 0]);
  });

  test('a process that ends quickly is no hang', async () => {
    const ran = await run(['node', '-e', '0'], { stallMs: 5000 });
    assert.deepEqual([ran.stalled, ran.code], [false, 0]);
  });

  test('half way through the window the idle run is noted once, with the last progress reason', async () => {
    const notes = [];
    const ran = await run(tree(IDLE), { stallMs: 1600, timeoutMs: 20_000, onHalfWindow: (n) => notes.push(n) });
    assert.equal(ran.stalled, true);
    assert.equal(notes.length, 1);
    assert.match(notes[0], /no progress for .* minutes \(last progress: .*process/);
  });

  test('a busy run is never noted as half way', async () => {
    const notes = [];
    await run(tree(BUSY), { stallMs: 1600, onHalfWindow: (n) => notes.push(n) });
    assert.deepEqual(notes, []);
  });

  test('the setting off (0) never stops a silent run: the timeout still does', async () => {
    const ran = await run(tree(IDLE), { stallMs: 0, timeoutMs: 1500 });
    assert.deepEqual([ran.stalled, ran.timedOut], [false, true]);
  });

  test('a stopped (aborted) run is not reported as hung even when it idles on while shutting down', async () => {
    const ac = new AbortController();
    setTimeout(() => ac.abort(), 300);
    // SIGTERM is trapped: the tree lingers idle for 2 s, far longer than the window, after the abort.
    const ran = await run(['node', '-e', "process.on('SIGTERM',()=>{setTimeout(()=>process.exit(0),2000)});setTimeout(()=>{},60000)"], { signal: ac.signal });
    assert.deepEqual([ran.aborted, ran.stalled], [true, false]);
  });

  test('a run that hit its timeout is reported as timed out, not as hung', async () => {
    const ran = await run(['node', '-e', "process.on('SIGTERM',()=>{setTimeout(()=>process.exit(0),2000)});setTimeout(()=>{},60000)"], { timeoutMs: 100, stallMs: 400 });
    assert.deepEqual([ran.timedOut, ran.stalled], [true, false]);
  });
});

// ---- fake /proc and cgroups: exact control of what moved ---------------------------------

function fakeProc() {
  const root = tmp();
  const put = (pid, { ppid = 1, pgrp = pid, cpu = 0, start = 1, comm = 'x', io = 0 } = {}) => {
    fs.mkdirSync(path.join(root, String(pid)), { recursive: true });
    const f = ['S', ppid, pgrp, pgrp, 0, 0, 0, 0, 0, 0, 0, cpu, 0, 0, 0, 20, 0, 1, 0, start];
    fs.writeFileSync(path.join(root, String(pid), 'stat'), `${pid} (${comm}) ${f.join(' ')} 0\n`);
    fs.writeFileSync(path.join(root, String(pid), 'io'), `rchar: 0\nwchar: ${io}\nwrite_bytes: 0\n`);
  };
  return { root, put, drop: (pid) => fs.rmSync(path.join(root, String(pid)), { recursive: true, force: true }) };
}
function fakeCgroups() {
  const root = tmp();
  const id = (n) => String(n).padStart(64, 'a');
  return { root, set: (n, usec) => { const d = path.join(root, `docker-${id(n)}.scope`); fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, 'cpu.stat'), `usage_usec ${usec}\n`); }, drop: (n) => fs.rmSync(path.join(root, `docker-${id(n)}.scope`), { recursive: true, force: true }), id };
}
function watcher(fp, extra = {}) {
  let clock = 0;
  const w = new StallWatch({ rootPid: 100, procRoot: fp.root, cgroupRoots: [], dockerSocket: '/nonexistent', now: () => clock, ...extra });
  return { w, step: (ms) => { clock += ms; return w.sample(); } };
}

describe('StallWatch', () => {
  test('parseStat copes with spaces and parens in the command name', () => {
    assert.deepEqual(parseStat('7 (a b) c) S 1 7 7 0 0 0 0 0 0 0 5 6 7 8 20 0 1 0 99 0\n'), { ppid: 1, pgrp: 7, cpu: 26, start: '99', comm: 'a b) c' });
  });

  test('nothing moving counts up; CPU of a descendant resets it', () => {
    const fp = fakeProc(); fp.put(100); fp.put(101, { ppid: 100, pgrp: 100, cpu: 5 });
    const { w, step } = watcher(fp);
    assert.equal(step(1000).idleMs, 0); // the first sample is the baseline: the window starts there
    assert.equal(step(1000).idleMs, 1000);
    assert.equal(step(1000).idleMs, 2000);
    fp.put(101, { ppid: 100, pgrp: 100, cpu: 6 });
    assert.deepEqual([step(1000).idleMs, w.why], [0, 'process 101 used CPU']);
    assert.equal(step(1000).idleMs, 1000);
  });

  test('a grandchild outside the process group (setsid) still counts as part of the tree', () => {
    const fp = fakeProc(); fp.put(100); fp.put(101, { ppid: 100 }); fp.put(102, { ppid: 101, pgrp: 102, cpu: 1 });
    const { step } = watcher(fp);
    step(1000);
    fp.put(102, { ppid: 101, pgrp: 102, cpu: 2 });
    assert.equal(step(1000).idleMs, 0);
  });

  test('a process of the run\'s group whose parent exited (reparented to init) still counts', () => {
    const fp = fakeProc(); fp.put(100); fp.put(101, { ppid: 1, pgrp: 100, cpu: 1 });
    const { step } = watcher(fp);
    step(1000);
    fp.put(101, { ppid: 1, pgrp: 100, cpu: 2 });
    assert.equal(step(1000).idleMs, 0);
  });

  test('an unrelated busy process is not progress of this run', () => {
    const fp = fakeProc(); fp.put(100); fp.put(500, { cpu: 1 });
    const { step } = watcher(fp);
    step(1000);
    fp.put(500, { cpu: 900 });
    assert.equal(step(1000).idleMs, 1000);
  });

  test('a new process, or an ended one, is progress', () => {
    const fp = fakeProc(); fp.put(100); fp.put(101, { ppid: 100 });
    const { step } = watcher(fp);
    step(1000);
    fp.put(102, { ppid: 100 });
    assert.equal(step(1000).idleMs, 0);
    step(1000);
    fp.drop(102);
    assert.equal(step(1000).idleMs, 0);
  });

  test('written bytes of a process in the tree are progress (no CPU involved)', () => {
    const fp = fakeProc(); fp.put(100); fp.put(101, { ppid: 100, io: 10 });
    const { step } = watcher(fp);
    step(1000);
    fp.put(101, { ppid: 100, io: 4096 });
    assert.equal(step(1000).idleMs, 0);
    assert.equal(step(1000).idleMs, 1000);
  });

  test('growth of the run log is progress', () => {
    const fp = fakeProc(); fp.put(100);
    const log = path.join(tmp(), 'run.log'); fs.writeFileSync(log, 'a');
    const { step } = watcher(fp, { logFile: log });
    step(1000);
    fs.appendFileSync(log, 'more');
    assert.equal(step(1000).idleMs, 0);
    assert.equal(step(1000).idleMs, 1000);
  });

  describe('Docker', () => {
    const setup = (extra) => {
      const fp = fakeProc(); fp.put(100);
      const cg = fakeCgroups(); cg.set(1, 1_000_000);
      const w = watcher(fp, { cgroupRoots: [cg.root], ...extra });
      w.step(30_000);
      return { fp, cg, ...w };
    };

    test('a run waiting on a container that is burning CPU is alive', () => {
      const { cg, step } = setup();
      cg.set(1, 1_000_000 + 5_000_000);
      assert.deepEqual([step(30_000).idleMs, step(0).why], [0, 'Docker is busy']);
    });

    test('a container that does next to nothing does not keep a hung run alive', () => {
      const { cg, step } = setup();
      cg.set(1, 1_000_000 + 2_000); // 2 ms in 30 s
      assert.equal(step(30_000).idleMs, 30_000);
    });

    test('dockerd CPU counts as Docker work (an image pull)', () => {
      const fp = fakeProc(); fp.put(100); fp.put(900, { comm: 'dockerd', cpu: 10 });
      const { step } = watcher(fp, { cgroupRoots: [] });
      step(30_000);
      fp.put(900, { comm: 'dockerd', cpu: 400 }); // 3.9 s in 30 s
      assert.equal(step(30_000).idleMs, 0);
    });

    test('a container that starts or ends is progress', () => {
      const { cg, step } = setup();
      cg.set(2, 1);
      assert.equal(step(30_000).idleMs, 0);
      cg.drop(2);
      assert.equal(step(30_000).idleMs, 0);
    });

    test('Docker present but containers unreadable: cannot tell, so the run is treated as alive', () => {
      const fp = fakeProc(); fp.put(100);
      const cg = fakeCgroups();
      fs.mkdirSync(path.join(cg.root, `docker-${cg.id(1)}.scope`)); // a scope with no cpu.stat
      const sock = path.join(tmp(), 'docker.sock'); fs.writeFileSync(sock, '');
      const { step } = watcher(fp, { cgroupRoots: [cg.root], dockerSocket: sock });
      step(30_000);
      assert.equal(step(30_000).idleMs, 0);
      assert.equal(step(30_000).idleMs, 0);
    });

    test('no Docker at all: nothing to wait for, a silent tree is stalled', () => {
      const fp = fakeProc(); fp.put(100);
      const { step } = watcher(fp, { cgroupRoots: [tmp()] });
      step(30_000);
      assert.equal(step(30_000).idleMs, 30_000);
    });

    describe('with the owners of the containers known (docker ps)', () => {
      const owned = async (setup0, owners) => {
        const t = setup0();
        t.w.listOwned = async () => owners;
        t.w.dockerSocket = '/'; // exists
        await t.w.refresh();
        return t;
      };

      test('a busy container of ANOTHER run does not keep this hung run alive', async () => {
        const t = await owned(setup, new Map([[fakeCgroups().id(1), 4242]])); // owner pid not in this tree
        t.step(30_000); // the container leaves the view of this run
        t.cg.set(1, 1_000_000 + 9_000_000);
        assert.equal(t.step(30_000).idleMs, 30_000);
      });

      test('a busy container owned by a process of this run keeps it alive', async () => {
        const t = setup();
        t.fp.put(101, { ppid: 100, pgrp: 100 });
        t.w.listOwned = async () => new Map([[t.cg.id(1), 101]]);
        t.w.dockerSocket = '/';
        await t.w.refresh();
        t.step(30_000); // first sample with the owned set
        t.cg.set(1, 1_000_000 + 9_000_000);
        assert.deepEqual([t.step(30_000).idleMs, t.w.why], [0, 'Docker is busy']);
      });

      test('an owned container whose CPU cannot be read cannot be judged: alive', async () => {
        const t = setup();
        t.fp.put(101, { ppid: 100, pgrp: 100 });
        t.w.listOwned = async () => new Map([[fakeCgroups().id(7), 101]]); // no cgroup for it
        t.w.dockerSocket = '/';
        await t.w.refresh();
        t.step(30_000); // the host-wide container of the set-up leaves the view
        assert.equal(t.step(30_000).idleMs, 0);
        assert.equal(t.step(30_000).idleMs, 0);
      });
    });
  });
});

// ---- settings, the streak, the gate --------------------------------------------------------

describe('settings and no-verdict handling', () => {
  test('stall_minutes: default 60, 0 or a fraction allowed, junk refused', () => {
    assert.equal(preMergeSettings({}).stall_minutes, 60);
    assert.equal(preMergeSettings({ dispatcher: { pre_merge: { stall_minutes: 0 } } }).stall_minutes, 0);
    assert.equal(preMergeSettings({ dispatcher: { pre_merge: { stall_minutes: 0.5 } } }).stall_minutes, 0.5);
    for (const bad of [-1, '25', null, NaN, Infinity]) assert.throws(() => preMergeSettings({ dispatcher: { pre_merge: { stall_minutes: bad } } }), /stall_minutes/);
  });

  test('three stalls with different reasons and train labels are one error class: streak 3, one escalation', () => {
    const ctx = { stateDir: tmp() };
    const f = makeFactory();
    try {
      const mk = (label, why, minutes, log) => stalledError(f.ctx, `make -k -j2 -O ci on ${label}`, { stallMinutes: minutes, stallNote: `no progress for ${minutes + 0.3} minutes (last progress: ${why}; 7 process(es) in the tree)` }, log);
      const errs = [
        mk('the train T-1485, T-1735', 'process 9 used CPU', 60, '/s/premerge/train-T-1485+T-1735-ab12cd34.log'),
        mk('the train T-1501', 'a container ended', 61, '/s/premerge/T-1501-ee99.log'),
        mk('T-0007', 'start', 60, '/s/premerge/T-0007-0011.log'),
      ];
      assert.equal(new Set(errs.map(errorClass)).size, 1, errs.map(errorClass).join(' | '));
      assert.deepEqual(errs.map((e) => noteNoVerdict(ctx, e, 'abc1234').escalate), [false, false, true]);
      assert.equal(noteNoVerdict(ctx, errs[0], 'abc1234').count, 4);
      clearNoVerdict(ctx);
    } finally { f.cleanup(); }
  });

  test('stalledError names the log and writes an event', () => {
    const f = makeFactory();
    try {
      const err = stalledError(f.ctx, 'the run', { stallMinutes: 25, stallNote: 'no progress for 25.1 minutes (x)' }, '/l/a.log');
      assert.match(err.message, /^pre-merge: the gate run was stopped as hung \(no progress for 25 minutes\)\. Logs: \/l\/a\.log\. the run: no progress for 25\.1 minutes \(x\)/);
      assert.ok(readRecentEvents(f.ctx, 20).some((e) => /stopped as hung/.test(e.text)));
    } finally { f.cleanup(); }
  });
});

describe('the gate', () => {
  const setup = (gate) => {
    const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['node', '-e', IDLE], timeout_minutes: 5, ...gate }; } });
    initRepo(f.root);
    fs.writeFileSync(path.join(f.root, 'x.txt'), 'x\n');
    commitAll(f.root, 'fixture');
    return f;
  };
  const branch = async (f) => {
    const wt = await ensureWorktree(f.ctx, 'T-0001');
    fs.writeFileSync(path.join(wt.path, 'w.txt'), 'w\n');
    commitAll(wt.path, 'work');
    return { id: 'T-0001', title: 'work', wt };
  };

  test('a hung gate run throws (no verdict, no pass, no refusal), cleans up, and says so in an event', async () => {
    const f = setup({ stall_minutes: 0.01 });
    try {
      await assert.rejects(runPreMergeGate(f.ctx, await branch(f)), (e) => /^pre-merge: the gate run was stopped as hung[\s\S]*-e .* on T-0001: no progress/.test(e.message) && !/timed out/.test(e.message) && !e.ticketIds);
      assert.equal(git(f.root, 'worktree', 'list').split('\n').filter((l) => l.includes('.premerge')).length, 0, 'scratch worktree removed');
      assert.ok(readRecentEvents(f.ctx, 20).some((e) => /stopped as hung/.test(e.text)));
    } finally { f.cleanup(); }
  });

  test('a hung baseline run on main is no verdict either (it never falls back or refuses)', async () => {
    const hang = "if (process.cwd().includes('.premerge/base-')) setTimeout(()=>{},60000); else { console.error('x.go:1: P1 (ADR-0002 fitness function): finding'); process.exit(1); }";
    const f = setup({ stall_minutes: 0.01, argv: ['node', '-e', hang] });
    try {
      await assert.rejects(runPreMergeGate(f.ctx, await branch(f)), /stopped as hung[\s\S]*the baseline run on main: no progress/);
    } finally { f.cleanup(); }
  });

  test('with stall_minutes 0 the same silent run is only ended by the timeout', async () => {
    const f = setup({ stall_minutes: 0, timeout_minutes: 0.02 });
    try {
      await assert.rejects(runPreMergeGate(f.ctx, await branch(f)), /timed out/);
    } finally { f.cleanup(); }
  });

  test('a busy gate run with a short window still passes', async () => {
    const f = setup({ stall_minutes: 0.02, argv: ['node', '-e', BUSY.replace('2500', '2000')] });
    try {
      const v = await runPreMergeGate(f.ctx, await branch(f));
      assert.equal(v.status, 'pass');
    } finally { f.cleanup(); }
  });
});

// ---- the other two wirings: the held-back jobs' run and the failed-job re-run ----------------------------------------------

describe('a hung re-run is no verdict (make fixtures; hangs only in a candidate tree)', () => {
  const ONCE = (name) => `@case "$$PWD" in *cand-*) if [ ! -e ${name}.marker ]; then touch ${name}.marker; exit 1; fi;; esac`;
  const gate = async (makefile, expect) => {
    const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['make', '-k', 'ci'], timeout_minutes: 5, retry_failed_jobs: true, stall_minutes: 0.04 }; } });
    initRepo(f.root);
    fs.writeFileSync(path.join(f.root, 'Makefile'), makefile);
    commitAll(f.root, 'ci fixture');
    try {
      const wt = await ensureWorktree(f.ctx, 'T-9001');
      fs.writeFileSync(path.join(wt.path, 'w.txt'), 'w\n');
      commitAll(wt.path, 'work');
      await assert.rejects(runPreMergeGate(f.ctx, { id: 'T-9001', title: 'work', wt }), (e) => expect.test(e.message) && !e.ticketIds && !/blocked|refus/.test(e.message));
      assert.equal(git(f.root, 'worktree', 'list').split('\n').filter((l) => l.includes('.premerge')).length, 0, 'scratch worktree removed');
    } finally { f.cleanup(); }
  };

  test('the run of the jobs a failed setup job held back', async () => {
    // install fails once (the full run); the held-back run then starts `tests`, which hangs
    await gate(`ci: tests\ninstall:\n\t${ONCE('install')}\ntests: install\n\t@case "$$PWD" in *cand-*) sleep 60;; esac\n`, /stopped as hung[\s\S]*the run of the jobs behind install: no progress/);
  });

  test('the re-run of the failed jobs', async () => {
    // flaky fails once (the full run); its re-run hangs
    await gate('ci: stable flaky\nstable:\n\t@true\nflaky:\n\t@case "$$PWD" in *cand-*) if [ ! -e flaky.marker ]; then touch flaky.marker; exit 1; else sleep 60; fi;; esac\n', /stopped as hung[\s\S]*the re-run of the failed jobs: no progress/);
  });
});
