// The light filter cannot spend the whole time limit and return nothing (2026-12-01/02: three runs timed out after 180
// minutes). Each phase has its own limit; what finished is kept and judged, what did not is named, a partial run is never
// a pass, and finished work is not run again. These run the real factory/bin/light-filter.sh with a stand-in `go`.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { lightEnv, preMergeSettings, runPreMergeGate } from '../lib/premerge.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { listEntities, readRecentEvents } from '../lib/store.mjs';
import { commitAll, initRepo, makeFactory, REAL_FACTORY, ticketInput } from './helpers.mjs';

// quick-slow / fit-slow / main-slow: that step hangs. fit-bad.txt: the fitness check fails.
const MAKEFILE = `prescreen:
\t@echo prescreen >> $$TRACE
\t@if [ -e quick-slow ]; then sleep 60; fi
lint-web:
\t@echo lintweb >> $$TRACE
fit:
\t@echo fitness >> $$TRACE
\t@if [ -e fit-bad.txt ]; then cat fit-bad.txt; exit 1; fi
\t@if [ -e fit-flaky.txt ] && [ ! -e $$TRACE.flaked ]; then touch $$TRACE.flaked; cat fit-flaky.txt; exit 1; fi
fit-slow:
\t@if [ -e fit-slow-on ]; then sleep 60; fi
`;
// Two packages. go-slow: pkg/slow hangs. go-bad.txt: pkg/quick fails TestReal.
const GO = `#!/bin/sh
if [ "$1" = list ]; then echo "example.com/m/quick|$PWD/quick|||"; echo "example.com/m/slow|$PWD/slow|||"; exit 0; fi
echo "$*" >> $TRACE.args
for last; do :; done
case "$last" in
  */slow) if [ -e go-slow ]; then sleep 60; fi;
    if [ -e go-late ]; then if [ ! -e $TRACE.late ]; then touch $TRACE.late; sleep 60; fi; printf -- '--- FAIL: TestLate (0.1s)\\nFAIL\\t%s\\t0.1s\\n' "$last"; exit 1; fi; printf 'ok  \\t%s\\t0.1s\\n' "$last";;
  */quick) if [ -e go-bad.txt ]; then printf -- '--- FAIL: TestReal (0.1s)\\nFAIL\\t%s\\t0.1s\\n' "$last"; exit 1; fi; printf 'ok  \\t%s\\t0.1s\\n' "$last";;
esac
`;
const BAD = 'internal/x/a.go:5: P1 (ADR-0002 fitness function): bad thing\n';
const LIMITS = { quick: 0.04, fitness: 0.04, go: 0.05, main: 0.05 }; // minutes: 2.4 to 3 seconds

function setup({ branch = {}, limits = LIMITS, fitness = 'fit fit-slow', pm = {} } = {}) {
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'phasebin-'));
  fs.writeFileSync(path.join(bin, 'go'), GO, { mode: 0o755 });
  const trace = path.join(bin, 'trace');
  const saved = { PATH: process.env.PATH, TRACE: process.env.TRACE, LIGHT_FITNESS: process.env.LIGHT_FITNESS, LIGHT_SPLIT: process.env.LIGHT_SPLIT };
  Object.assign(process.env, { PATH: `${bin}:${saved.PATH}`, TRACE: trace, LIGHT_FITNESS: fitness, LIGHT_SPLIT: '' });
  const argv = ['bash', path.join(REAL_FACTORY, 'bin', 'light-filter.sh')];
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['node', '-e', ''], prescreen_argv: argv, prescreen_ahead: true, timeout_minutes: 5, prescreen_phase_minutes: limits, prescreen_go_cache: true, ...pm }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'Makefile'), MAKEFILE);
  for (const p of ['quick', 'slow']) { fs.mkdirSync(path.join(f.root, p)); fs.writeFileSync(path.join(f.root, p, 'a.go'), 'package p\n'); }
  commitAll(f.root, 'ci fixture');
  const run = async (id = 'T-9001', files = branch) => {
    const wt = await ensureWorktree(f.ctx, id);
    if (!fs.existsSync(path.join(wt.path, 'quick', 'b.go'))) {
      for (const p of ['quick', 'slow']) fs.writeFileSync(path.join(wt.path, p, 'b.go'), 'package p\n');
      for (const [n, t] of Object.entries(files)) fs.writeFileSync(path.join(wt.path, n), t);
      commitAll(wt.path, 'work');
    }
    return runPreMergeGate({ ...f.ctx, gateExtraEnv: lightEnv(f.ctx) }, { id, title: 'work' }, { argv });
  };
  const count = (s) => (fs.existsSync(trace) ? fs.readFileSync(trace, 'utf8').split('\n').filter((x) => x === s).length : 0);
  const goArgs = () => (fs.existsSync(`${trace}.args`) ? fs.readFileSync(`${trace}.args`, 'utf8').split('\n').filter((a) => a.startsWith('test ')) : []);
  const cleanup = () => {
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    f.cleanup(); fs.rmSync(bin, { recursive: true, force: true });
  };
  return { ...f, run, count, goArgs, trace, cleanup };
}
const baselines = (f) => { const d = path.join(f.ctx.stateDir, 'premerge'); return fs.readdirSync(d).filter((n) => /^baseline-.*\.json$/.test(n)); };

test('a package over the Go limit makes the run partial: not a pass, nothing refused, and the package is named', async () => {
  const f = setup({ branch: { 'go-slow': 'x\n' } });
  try {
    const v = await f.run();
    assert.equal(v.status, 'partial', v.summary);
    assert.match(v.notChecked.join('\n'), /go .*example\.com\/m\/slow/);
    assert.doesNotMatch(v.notChecked.join('\n'), /m\/quick/, 'the finished package was checked');
    assert.equal(fs.readdirSync(path.join(f.ctx.stateDir, 'premerge')).filter((n) => n.startsWith('baseline-tree')).length, 0, 'a partial run is never saved');
  } finally { f.cleanup(); }
});

test('a finding of a finished phase still refuses, and the summary names what was not checked', async () => {
  const f = setup({ branch: { 'go-slow': 'x\n', 'fit-bad.txt': BAD } });
  try {
    const v = await f.run();
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(v.findings.some((l) => /bad thing/.test(l)), v.findings.join('|'));
    assert.match(v.summary, /not checked/);
  } finally { f.cleanup(); }
});

test('a new Go failure of a finished package refuses although another package ran out of time', async () => {
  const f = setup({ branch: { 'go-slow': 'x\n', 'go-bad.txt': 'x\n' } });
  try {
    const v = await f.run();
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(v.findings.includes('FAIL TestReal'), v.findings.join('|'));
  } finally { f.cleanup(); }
});

test('a failure that only the re-check got far enough to see is not dropped when the first run was partial', async () => {
  const f = setup({ branch: { 'go-late': 'x\n', 'fit-flaky.txt': BAD }, pm: { retry_failed_jobs: true } });
  try {
    const v = await f.run();
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(v.findings.includes('FAIL TestLate'), v.findings.join('|'));
    assert.ok(!v.findings.some((l) => /bad thing/.test(l)), 'what did not happen again is not counted');
  } finally { f.cleanup(); }
});

test('a quick or fitness check over its limit: partial, no finding made of the killed job, the later phases still run', async () => {
  for (const [file, what] of [['quick-slow', /quick/], ['fit-slow-on', /fitness/]]) {
    const f = setup({ branch: { [file]: 'x\n' } });
    try {
      const v = await f.run();
      assert.equal(v.status, 'partial', `${file}: ${v.summary} ${v.findings.join('|')}`);
      assert.match(v.notChecked.join('\n'), what);
      assert.ok(f.goArgs().length >= 2, 'the Go tests ran');
    } finally { f.cleanup(); }
  }
});

test('finished phases are not run again on the same tree, and the Go tests may use the Go test cache', async () => {
  const f = setup({ branch: { 'go-slow': 'x\n' } });
  try {
    await f.run(); await f.run();
    assert.equal(f.count('prescreen'), 1);
    assert.equal(f.count('lintweb'), 1);
    assert.equal(f.count('fitness'), 1);
    assert.ok(f.goArgs().every((a) => !a.includes('-count=1')), f.goArgs().join('\n'));
  } finally { f.cleanup(); }
});

test('within its limits the filter passes as before', async () => {
  const f = setup({ limits: { quick: 1, fitness: 1, go: 1, main: 1 } });
  try {
    const v = await f.run();
    assert.equal(v.status, 'pass', `${v.summary} ${v.findings.join('|')}`);
  } finally { f.cleanup(); }
});

test('a partial pre-screen is no pass and no strike; it is tried again', async () => {
  const f = setup({ branch: { 'go-slow': 'x\n' }, pm: { screened_only: { unscreened_after_minutes: 600, retries: 2, retry_minutes: 0 }, prescreen_idle: true } });
  try {
    const t = createTicket(f.ctx, ticketInput({ title: 'slow', status: 'ready' }), 'x');
    const wt = await ensureWorktree(f.ctx, t.id);
    fs.writeFileSync(path.join(wt.path, 'slow', 'b.go'), 'package p\n'); fs.writeFileSync(path.join(wt.path, 'go-slow'), 'x\n'); commitAll(wt.path, 'work');
    claimTicket(f.ctx, t.id);
    for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
    setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
    const d = new Dispatcher(f.ctx); d.shared = false;
    await d.prescreenAhead(preMergeSettings(f.ctx.config)); await d.prescreenIdle();
    const now = listEntities(f.ctx, 'tickets').find((x) => x.id === t.id);
    assert.equal(now.status, 'done'); assert.equal(now.prescreen_failures ?? 0, 0); assert.equal(d.prescreenPass.has(t.id), false);
    assert.match(readRecentEvents(f.ctx, 50).map((e) => e.text).join('\n'), /could not judge.*not checked.*m\/slow/s);
    assert.ok(d.noVerdict.get(t.id).retryAt !== null);
  } finally { f.cleanup(); }
});

test('light-phase ends the whole process tree of an overdue command and keeps only the completed blocks', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lp-'));
  try {
    const script = path.join(dir, 's.sh');
    fs.writeFileSync(script, `echo done-block\necho "make: *** [a.mk:1: one] Error 1"\necho half\n(sleep 60 & echo $! > ${dir}/pid; wait)\n`);
    const r = spawnSync('node', [path.join(REAL_FACTORY, 'bin', 'light-phase.mjs'), '0.03', '--completed-only', '--', 'bash', script], { encoding: 'utf8', timeout: 40_000 });
    assert.equal(r.status, 124);
    assert.equal(r.stdout, 'done-block\nmake: *** [a.mk:1: one] Error 1\n');
    const pid = Number(fs.readFileSync(path.join(dir, 'pid'), 'utf8'));
    assert.throws(() => process.kill(pid, 0), 'the grandchild is gone');
    assert.equal(execFileSync('node', [path.join(REAL_FACTORY, 'bin', 'light-phase.mjs'), '1', '--', 'echo', 'hi'], { encoding: 'utf8' }), 'hi\n');
    assert.equal(spawnSync('node', [path.join(REAL_FACTORY, 'bin', 'light-phase.mjs'), '1', '--', 'false']).status, 1);
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
