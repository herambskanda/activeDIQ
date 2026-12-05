// The merge pipeline as the live config runs it, with the parts that were built side by side switched on together: the
// affected-only gate (ADR-0012 amendment A1) without pre-screen, screened-only trains or train check; conflicting
// tickets held first; the merge drain; the pre-done and admission checks; and the killed-job rule on a partial gate.
import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { admissionSettings } from '../lib/admission.mjs';
import { updateAffectedState, writeAffectedState } from '../lib/affectedstate.mjs';
import { parseMakeDatabase } from '../lib/makedb.mjs';
import { adoptBaseline, postMergeVerifySettings } from '../lib/postmerge.mjs';
import { preDoneSettings } from '../lib/predone.mjs';
import { preMergeSettings, runPreMergeGate } from '../lib/premerge.mjs';
import { listEntities, readRecentEvents, setMergeDrain, updateDispatcherState } from '../lib/store.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { REAL_FACTORY, commitAll, git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

const LIVE = JSON.parse(fs.readFileSync(path.join(REAL_FACTORY, 'config.json'), 'utf8'));

async function finished(f, title, files = {}) {
  const t = createTicket(f.ctx, ticketInput({ title, priority: 'P1', status: 'ready' }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  for (const [name, text] of Object.entries({ [`work-${t.id}.txt`]: 'work\n', ...files })) fs.writeFileSync(path.join(wt.path, name), text);
  commitAll(wt.path, `work ${t.id}`);
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  return t;
}
const get = (f, t) => listEntities(f.ctx, 'tickets').find((x) => x.id === t.id);

/** A dispatcher on the live merge settings; the gate, the train picker and the pre-screen are recorded stubs. */
function live() {
  const f = makeFactory();
  // makeFactory switches the gate and the affected-only parts off; this test wants exactly what is live.
  f.ctx.config.dispatcher.pre_merge = structuredClone(LIVE.dispatcher.pre_merge);
  f.ctx.config.dispatcher.post_merge_verify = { ...structuredClone(LIVE.dispatcher.post_merge_verify), paused_until: null }; // a temporary pause is not the flow
  f.ctx.config.dispatcher.pre_done = { ...structuredClone(LIVE.dispatcher.pre_done), enabled: false }; // the admission check names its checks
  initRepo(f.root);
  const d = new Dispatcher(f.ctx);
  d.shared = false;
  const seen = { gates: [], screens: [], admissions: [] };
  d.prescreenOne = async (t) => { seen.screens.push(t.id); };
  d.checkAdmission = async (ctx, t) => { seen.admissions.push(t.id); return { state: 'pass', report: 'stubbed' }; };
  /** The admission check (stubbed) for everything in line, then a merge pass. */
  d.admitAndMerge = async () => {
    for (let i = 0; i < 3; i++) { await d.admitAhead(); await d.admissionIdle(); }
    await d.mergePass(); await d.gateIdle();
  };
  d.formTrain = async (q) => { const ids = q.candidates.slice(0, q.maxTickets).map((c) => c.id); return { ids, minutes: 5, full: false }; };
  d.runGate = async (ctx, tickets, opts) => {
    seen.gates.push({ ids: tickets.map((t) => t.id), argv: opts.argv });
    return { status: 'pass', mode: 'stub', summary: 'stubbed', members: tickets.map((t) => t.id), conflicts: [] };
  };
  return { f, d, seen };
}

describe('the live settings together', () => {
  test('they are valid, and the pre-screen, screened-only trains and the train check are off', () => {
    const gate = preMergeSettings(LIVE);
    assert.ok(gate.affected_only);
    assert.deepEqual([gate.prescreen_ahead, gate.prescreen_idle, gate.screened_only, gate.train_check_argv, gate.train_fill, gate.train_prescreened_max], [false, false, null, null, null, 0]);
    assert.equal(postMergeVerifySettings(LIVE).enabled, true);
    assert.equal(preDoneSettings(LIVE).enabled, true);
    assert.ok(admissionSettings(LIVE), 'the admission check is on');
  });

  test('every make target the pre-done check names exists in this tree', () => {
    let db;
    try { db = execFileSync('make', ['-pRrq', ':'], { cwd: path.join(REAL_FACTORY, '..'), encoding: 'utf8', maxBuffer: 1 << 27, stdio: ['ignore', 'pipe', 'ignore'] }); } catch (err) { db = err.stdout; }
    const targets = parseMakeDatabase(db);
    const named = preDoneSettings(LIVE).checks.flatMap((c) => [c.argv, c.fix?.argv].filter((a) => a?.[0] === 'make').flatMap((a) => a.slice(1).filter((x) => !x.startsWith('-'))));
    assert.ok(named.length > 15);
    assert.deepEqual(named.filter((t) => !targets.has(t)), []);
  });

  test('admitted tickets are gated at once without a pre-screen pass; a conflicting one is held out; nothing is pre-screened', async () => {
    const { f, d, seen } = live();
    try {
      const a = await finished(f, 'first', { 'a.txt': 'a\n' });
      const clash = await finished(f, 'clashes with main', { 'shared.txt': 'branch\n' });
      const b = await finished(f, 'second', { 'b.txt': 'b\n' });
      fs.writeFileSync(path.join(f.root, 'shared.txt'), 'main\n');
      commitAll(f.root, 'main moves');
      // What screened-only trains left behind before the switch must not hold anything back.
      updateDispatcherState(f.ctx, { unscreened_since: new Date(0).toISOString() });
      await d.admitAndMerge();
      assert.equal(seen.gates.length, 1, readRecentEvents(f.ctx, 50).map((e) => e.text).join('\n'));
      assert.deepEqual(seen.gates[0].ids.sort(), [a.id, b.id].sort());
      assert.equal(seen.gates[0].argv, undefined, 'the gate chooses its own, affected-only command');
      assert.ok(get(f, a).links.merged && get(f, b).links.merged);
      assert.equal(get(f, clash).links.merged ?? null, null);
      assert.notEqual(get(f, clash).status, 'done', 'sent back at once, within the limit');
      assert.equal(get(f, clash).gate_failures ?? 0, 0);
      assert.deepEqual(seen.screens, []);
      assert.deepEqual(seen.admissions.sort(), [a.id, b.id].sort(), 'the conflicting one is not checked');
    } finally { f.cleanup(); }
  });

  test('the full run of main goes beside the gate, at low priority, so merging does not wait for it', () => {
    const verify = postMergeVerifySettings(LIVE);
    assert.equal(verify.beside_gate, true);
    assert.equal(verify.nice, 10, 'the gate beside it gets the processor first');
    assert.ok(verify.cooldown_minutes > admissionSettings(LIVE).fill_wait_minutes, 'the cooldown outlasts the wait of an idle gate for admitted tickets');
    assert.ok(verify.max_wait_minutes * 3 + verify.timeout_minutes * 2 < verify.max_unverified_hours * 60, 'the schedule alone never reaches the unverified limit');
  });

  // A busy queue over two days of simulated time: a gate is always wanted, every gate run lands something on main.
  for (const [name, gateMinutes, verifyMinutes, finishes] of [['finishes', 75, 90, true], ['never finishes', 75, 240, false]]) {
    test(`with beside_gate off, two days with a gate always wanted and a full run that ${name}: never side by side, neither starves`, async () => {
      const { f, d } = live();
      f.ctx.config.dispatcher.post_merge_verify.beside_gate = false;
      try {
        await finished(f, 'always in line');
        const limits = postMergeVerifySettings(f.ctx.config);
        let now = 0;
        let gate = null;
        let full = null;
        const log = { gates: [], full: [] };
        const held = (list) => new Promise((resolve) => list.push({ from: now, resolve }));
        d.runGate = async (ctx, tickets) => { await held(log.gates).then(() => {}); return { status: 'conflict', summary: 'stub', members: [], conflicts: [] }; };
        d.runVerify = async (settings, sha) => {
          await held(log.full);
          if (!finishes) { updateAffectedState(f.ctx, (st) => { st.noVerdict += 1; st.noVerdictAt = f.ctx.now().toISOString(); }); return; }
          adoptBaseline(f.ctx, sha, { findings: new Map(), log: '' });
          updateAffectedState(f.ctx, (st) => { st.noVerdict = 0; st.unverifiedSince = null; });
        };
        const settle = () => new Promise((r) => setTimeout(r, 0));
        for (let landed = 0; now < 48 * 60; now += 15, f.clock.advance(15 * 60_000)) {
          gate = log.gates.find((g) => !g.done) ?? null;
          if (gate && now - gate.from >= gateMinutes) {
            gate.done = now; gate.resolve(); await d.gateIdle();
            fs.writeFileSync(path.join(f.root, `landed-${++landed}.txt`), 'x\n');
            commitAll(f.root, `landed ${landed}`);
          }
          full = log.full.find((r) => !r.done) ?? null;
          if (full && now - full.from >= verifyMinutes) { full.done = now; full.resolve(); await d.verifyIdle(); }
          await d.admitAhead(); await d.admissionIdle();
          await d.mergePass(); await d.maybeVerifyMain(); await settle();
          assert.ok(!(d.gateLanes.length && d.verifyRun), `side by side at minute ${now}`);
        }
        const starts = log.full.map((r) => r.from);
        assert.ok(starts.length >= 3, `full runs started at ${starts}`);
        // After a run: one gate until main moves again, `max_wait_minutes`, and the gate in flight then.
        const longestWait = limits.max_wait_minutes + 2 * gateMinutes + 15;
        assert.ok(starts[0] <= gateMinutes + longestWait, `the first full run started at minute ${starts[0]}`);
        for (let i = 1; i < starts.length; i++) {
          const free = starts[i] - log.full[i - 1].done;
          assert.ok(free <= longestWait, `main waited ${free} minutes for run ${i + 1}`);
          assert.ok(log.gates.some((g) => g.from >= log.full[i - 1].done && g.from < starts[i]), `a gate ran between run ${i} and ${i + 1}`);
        }
        // With a run that cannot finish, all but the second attempt leave the gate `max_wait_minutes` or more.
        if (!finishes) for (let i = 2; i < starts.length; i++) assert.ok(starts[i] - log.full[i - 1].done >= limits.max_wait_minutes, `gates got ${starts[i] - log.full[i - 1].done} minutes`);
        d.mergePass = async () => {};
        for (const r of [...log.gates, ...log.full]) r.resolve();
        await d.gateIdle(); await d.verifyIdle();
      } finally { f.cleanup(); }
    });
  }

  test('with the full run of main red the line still moves, on the full gate', async () => {
    const { f, d, seen } = live();
    try {
      writeAffectedState(f.ctx, { fallback: { reason: 'main is red' } });
      const a = await finished(f, 'first');
      await finished(f, 'second');
      await d.admitAndMerge();
      assert.ok(seen.gates.length >= 1);
      assert.ok(get(f, a).links.merged);
      assert.deepEqual(seen.screens, []);
    } finally { f.cleanup(); }
  });

  test('a drain set while an affected-only train is gated stops the split: no further run, no strike', async () => {
    const { f, d } = live();
    try {
      const ts = [await finished(f, 'first'), await finished(f, 'second')];
      const runs = [];
      d.runGate = async (ctx, tickets) => {
        runs.push(tickets.length);
        setMergeDrain(f.ctx, { on: true, minutes: 30 });
        return { status: 'blocked', mode: 'new-findings', findings: ['x: bad'], summary: 'stubbed refusal', log: 'x.log', members: tickets.map((t) => t.id), conflicts: [] };
      };
      await d.admitAndMerge();
      assert.deepEqual(runs, [2]);
      for (const t of ts) assert.deepEqual([get(f, t).status, get(f, t).gate_failures ?? 0, get(f, t).links.merged ?? null], ['done', 0, null]);
    } finally { f.cleanup(); }
  });
});

// `unit` is killed by a signal where a file `kill-<kind>` says so: `cand` = in the merge result, `base` = on main.
const MAKEFILE = `ci: lint unit test-go
\t@echo "make ci: passed"
lint test-go:
\t@true
unit:
\t@case "$$(basename "$$PWD")" in cand*) if [ -f kill-cand ]; then kill -9 $$$$; fi; if [ -s unit.txt ]; then cat unit.txt >&2; false; fi;; base*) if [ -f kill-base ]; then kill -9 $$$$; fi;; esac
`;

describe('a killed job on a partial gate', () => {
  function setup(main = {}) {
    const f = makeFactory({
      config: (c) => {
        c.dispatcher.pre_merge = { enabled: true, argv: ['make', '-k', 'ci'], timeout_minutes: 5, retry_failed_jobs: true, affected_only: { train_minutes: 30 } };
        c.dispatcher.post_merge_verify = { enabled: true };
      },
    });
    initRepo(f.root);
    fs.writeFileSync(path.join(f.root, 'Makefile'), MAKEFILE);
    for (const [name, text] of Object.entries(main)) fs.writeFileSync(path.join(f.root, name), text);
    commitAll(f.root, 'ci fixture');
    f.ctx.planAffected = async () => ({ full: false, jobs: ['unit'], skipped: [], goPackages: [], goOnly: {}, why: {}, reasons: [], minutes: { total: 1, go: 0 }, argv: ['make', '-k', 'unit'] });
    return f;
  }
  const saved = (f) => fs.readdirSync(path.join(f.ctx.stateDir, 'premerge')).filter((n) => /^baseline-.*\.json$/.test(n));

  test('killed again on the merge result: no verdict, nothing saved of it', async () => {
    const f = setup();
    try {
      const t = await finished(f, 'killed', { 'kill-cand': 'x\n' });
      await assert.rejects(runPreMergeGate(f.ctx, t), /killed/);
      // Only main's own result may be kept (it ran to its end); nothing is saved for the merge result's tree.
      const main = git(f.root, 'rev-parse', 'main').slice(0, 12);
      assert.deepEqual(saved(f).filter((n) => !n.startsWith(`baseline-${main}-`)), []);
    } finally { f.cleanup(); }
  });

  test('killed on main while main is judged: nobody is refused and no baseline is built from it', async () => {
    const f = setup({ 'kill-base': 'x\n' });
    try {
      const t = await finished(f, 'new finding', { 'unit.txt': 'internal/u/x.go:3: P1 (ADR-0002 fitness function): new\n' });
      await assert.rejects(runPreMergeGate(f.ctx, t), /killed/);
      assert.deepEqual(saved(f), []);
      assert.equal(git(f.root, 'rev-list', '--count', 'HEAD'), '2');
    } finally { f.cleanup(); }
  });
});
