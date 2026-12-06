// The full run of main behind the affected-only gate: when it is green, when it sends the factory back to the full
// gate, what ticket it raises, and what a timeout or a killed run does (ADR-0012 amendment A1).
import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { readAffectedState, writeAffectedState } from '../lib/affectedstate.mjs';
import { completeBaselineFor, gateEnv, preMergeSettings } from '../lib/premerge.mjs';
import { postMergeVerifySettings } from '../lib/postmerge.mjs';
import { listEntities, readRecentEvents, setMergeDrain, updateEntity } from '../lib/store.mjs';
import { createTicket } from '../lib/tickets.mjs';
import { findingKey } from '../lib/mainred.mjs';
import { commitAll, git, initRepo, makeFactory } from './helpers.mjs';

// `ci`: two jobs; `check` prints violations.txt; `flaky` fails only the first time it runs in a tree; `hang` sleeps.
const MAKEFILE = `ci: check other
\t@echo "make ci: passed"
check:
\t@if [ -f hang ]; then sleep 60; fi
\t@if [ -s violations.txt ]; then cat violations.txt >&2; false; fi
other:
\t@if [ -f flaky ] && [ ! -f seen ]; then touch seen; echo "internal/f/f.go:1: P1 (ADR-0002 fitness function): flaky" >&2; false; fi
`;
const finding = (msg) => `internal/a/x.go:3: P1 (ADR-0002 fitness function): ${msg}\n`;

function setup({ verify = {}, gate = {} } = {}) {
  const f = makeFactory({
    config: (c) => {
      c.dispatcher.pre_merge = { enabled: true, argv: ['make', '-k', 'ci'], timeout_minutes: 5, affected_only: { train_minutes: 30 }, ...gate };
      c.dispatcher.post_merge_verify = { enabled: true, argv: ['make', '-k', 'ci'], timeout_minutes: 1, cooldown_minutes: 0, raise_ticket: true, ...verify };
    },
  });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'Makefile'), MAKEFILE);
  commitAll(f.root, 'ci fixture');
  const dispatcher = new Dispatcher(f.ctx);
  const run = async () => { await dispatcher.maybeVerifyMain(); await dispatcher.verifyIdle(); };
  return { f, dispatcher, run };
}
function commit(f, files, message) {
  for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(f.root, name), text);
  commitAll(f.root, message);
  return git(f.root, 'rev-parse', 'HEAD').trim();
}
const red = (f) => listEntities(f.ctx, 'tickets').filter((t) => (t.tags ?? []).includes('main-red'));

describe('the full run of main', () => {
  test('paused_until: nothing runs before that time, and it runs again by itself afterwards', async () => {
    const { f, run } = setup({ verify: { paused_until: '2099-01-01T00:00:00Z' } });
    await run();
    assert.equal(readAffectedState(f.ctx).green, null);
    assert.equal(readRecentEvents(f.ctx, 50).filter((e) => /paused until/.test(e.text)).length, 1);
    f.ctx.config.dispatcher.post_merge_verify.paused_until = '2000-01-01T00:00:00Z'; // the fixture clock is not the wall clock
    await run();
    assert.equal(readAffectedState(f.ctx).green.sha, git(f.root, 'rev-parse', 'HEAD').trim());
  });

  test('paused_until must be a date-time', () => {
    assert.throws(() => postMergeVerifySettings({ dispatcher: { post_merge_verify: { paused_until: 'tonight' } } }), /paused_until/);
  });

  test('green: it becomes the last green run and its result is a full result of the tree', async () => {
    const { f, run } = setup();
    await run();
    const sha = git(f.root, 'rev-parse', 'HEAD').trim();
    const state = readAffectedState(f.ctx);
    assert.equal(state.green.sha, sha);
    assert.equal(state.fallback, null);
    assert.ok(await completeBaselineFor(f.ctx, preMergeSettings(f.ctx.config), sha));
  });

  test('a new finding: full gate, one P0 ticket naming the merges since the last green run; green again ends it', async () => {
    const { f, run } = setup();
    await run();
    commit(f, { 'a.txt': 'a' }, 'Merge T-0007: first');
    commit(f, { 'violations.txt': finding('broke') }, 'Merge T-0008: second');
    await run();
    const state = readAffectedState(f.ctx);
    assert.match(state.fallback.reason, /1 new finding|2 new finding/);
    assert.equal(red(f).length, 1);
    assert.equal(red(f)[0].priority, 'P0');
    assert.match(red(f)[0].body, /T-0007[\s\S]*|T-0008/);
    assert.match(red(f)[0].body, /T-0008: second/);
    // Still red on the next commit: no second ticket, still the full gate, and the finding is not accepted.
    commit(f, { 'b.txt': 'b' }, 'Merge T-0009: third');
    await run();
    assert.equal(red(f).length, 1);
    assert.ok(readAffectedState(f.ctx).fallback);
    commit(f, { 'violations.txt': '' }, 'Merge T-0010: fix');
    await run();
    assert.equal(readAffectedState(f.ctx).fallback, null);
  });

  test('a finding that does not show twice is no finding', async () => {
    const { f, run } = setup();
    await run();
    commit(f, { flaky: '1' }, 'flaky');
    await run();
    assert.equal(readAffectedState(f.ctx).fallback, null);
    assert.equal(red(f).length, 0);
  });

  test('a timeout is no verdict; twice in a row sends the factory back to the full gate, and a green run ends that', async () => {
    const { f, run } = setup({ verify: { timeout_minutes: 0.01 } });
    commit(f, { hang: '1' }, 'hangs');
    await run();
    assert.equal(readAffectedState(f.ctx).noVerdict, 1);
    assert.equal(readAffectedState(f.ctx).fallback, null);
    await run();
    assert.match(readAffectedState(f.ctx).fallback.reason, /without a result 2 times/);
    assert.equal(red(f).length, 0, 'nobody is blamed');
    assert.ok(listEntities(f.ctx, 'actions').some((a) => /cannot finish/.test(a.title)));
    fs.rmSync(path.join(f.root, 'hang'));
    git(f.root, 'commit', '-qam', 'fixed');
    f.ctx.config.dispatcher.post_merge_verify.timeout_minutes = 1;
    await run();
    assert.equal(readAffectedState(f.ctx).fallback, null);
  });

  test('main without a finished run for too long: full gate', async () => {
    const { f, dispatcher } = setup({ verify: { max_unverified_hours: 1 } });
    dispatcher.nextVerifyAt = Number.MAX_SAFE_INTEGER;
    await dispatcher.maybeVerifyMain();
    f.clock.advance(2 * 3_600_000);
    await dispatcher.maybeVerifyMain();
    assert.match(readAffectedState(f.ctx).fallback.reason, /no finished full run for 1 hours/);
  });

  test('beside_gate: starts while a gate run is in flight; without it, waits, and once overdue holds new gate runs', async () => {
    for (const beside of [true, false]) {
      const { f, dispatcher } = setup({ verify: { beside_gate: beside, max_wait_minutes: 60 } });
      dispatcher.gateLanes = [{ ids: ['T-0001'], run: Promise.resolve() }];
      await dispatcher.maybeVerifyMain();
      assert.equal(Boolean(dispatcher.verifyRun), beside);
      const settings = preMergeSettings(f.ctx.config);
      if (beside) { assert.equal(dispatcher.heldForFullRun(settings), false); await dispatcher.verifyIdle(); continue; }
      assert.equal(dispatcher.heldForFullRun(settings), false);
      f.clock.advance(61 * 60_000);
      await dispatcher.maybeVerifyMain();
      assert.equal(dispatcher.heldForFullRun(settings), true);
    }
  });

  test('beside a gate it has PostgreSQL test slots of its own, so the gate never queues behind it', async () => {
    const { f, run } = setup({ verify: { beside_gate: true } });
    const out = path.join(f.root, '.git', 'pool.txt');
    const sha = commit(f, { Makefile: `ci: check other\n\t@echo "make ci: passed"\ncheck other:\n\t@echo "$@ $$ACTIVEDIQ_TEST_PG_POOL $$ACTIVEDIQ_TEST_PG_MAX" >> ${out}\n` }, 'record the pool');
    await run();
    assert.equal(readAffectedState(f.ctx).green.sha, sha);
    const lines = fs.readFileSync(out, 'utf8').trim().split('\n').sort();
    assert.deepEqual(lines, ['check main 6', 'other main 6']);
    assert.equal(gateEnv(f.ctx).ACTIVEDIQ_TEST_PG_POOL, 'gate', 'the gate keeps its own');
  });

  test('settings', () => {
    assert.equal(postMergeVerifySettings({ dispatcher: {} }).beside_gate, false);
    assert.equal(postMergeVerifySettings({ dispatcher: {} }).red_reruns, 1);
    assert.throws(() => postMergeVerifySettings({ dispatcher: { post_merge_verify: { max_no_verdict: 0 } } }), /at least 1/);
  });
});

// A finding that shows on the first `n` runs of the check in this repository, whatever the tree: a flaky red run.
function flakyFirst(f, n) {
  const seen = path.join(f.root, '.git', 'seen-red');
  const check = `\t@echo x >> ${seen}; if [ $$(wc -l < ${seen}) -le ${n} ]; then echo "internal/a/x.go:3: P1 (ADR-0002 fitness function): flaky" >&2; false; fi`;
  return commit(f, { Makefile: `ci: check other\n\t@echo "make ci: passed"\ncheck:\n${check}\nother:\n\t@true\n` }, `Merge T-0011: flaky for ${n}`);
}
const events = (f) => readRecentEvents(f.ctx, 500).map((e) => e.text);
const starts = (f) => events(f).filter((t) => /the full run of main \S+ starts/.test(t)).length;

describe('a red full run of a commit main still sits on', () => {
  test('is run once more: a flaky first run does not keep the affected-only gate off until something else merges', async () => {
    const { f, run } = setup();
    await run();
    const sha = flakyFirst(f, 2); // the run and its re-run of the failed job
    await run();
    assert.ok(readAffectedState(f.ctx).fallback);
    assert.ok(events(f).some((t) => /one more full run of this commit follows/.test(t)));
    await run();
    assert.equal(readAffectedState(f.ctx).fallback, null);
    assert.equal(readAffectedState(f.ctx).green.sha, sha);
    const base = await completeBaselineFor(f.ctx, preMergeSettings(f.ctx.config), sha);
    assert.equal(base.findings.size, 0, 'the red result of this tree no longer stands for main');
    assert.equal(red(f).length, 1);
  });

  test('red again: no further run until main moves, and no second ticket', async () => {
    const { f, run } = setup();
    await run();
    commit(f, { 'violations.txt': finding('broke') }, 'Merge T-0008: second');
    const before = starts(f);
    await run();
    await run();
    await run();
    await run();
    assert.equal(starts(f) - before, 2);
    assert.ok(readAffectedState(f.ctx).fallback);
    assert.equal(red(f).length, 1);
    assert.ok(events(f).some((t) => /no further full run of this commit/.test(t)));
  });

  test('red_reruns 0: judged once', async () => {
    const { f, run } = setup({ verify: { red_reruns: 0 } });
    await run();
    commit(f, { 'violations.txt': finding('broke') }, 'broke');
    const before = starts(f);
    await run();
    await run();
    assert.equal(starts(f) - before, 1);
  });
});

describe('which open main-red ticket stands for a new red run', () => {
  const KEY = 'internal/a/x.go: P1 (ADR-0002 fitness function): broke';
  const ALL = `FAILED check\n- ${KEY}`;
  const old = (f, { finding: listed = 'FAILED ci-proof', input = {} } = {}) => createTicket(f.ctx, {
    title: 'main is red', type: 'bug', owner: 'backend-engineer', priority: 'P0', status: 'ready', tags: ['main-red'],
    summary: 's', body: `New findings:\n- ${listed}\n\nLanded since the last check:\n- x`, acceptance: ['a'], ...input,
  });
  const dep = (f) => createTicket(f.ctx, { title: 'host', type: 'ops', owner: 'devops-engineer', status: 'ready', summary: 's', acceptance: ['a'] });
  const set = (f, id, fields) => updateEntity(f.ctx, 'tickets', id, (t) => { Object.assign(t, fields); });
  async function goRed(before) {
    const x = setup({ verify: { red_reruns: 0 } });
    await x.run();
    const made = before?.(x.f);
    commit(x.f, { 'violations.txt': finding('broke') }, 'Merge T-0008: second');
    await x.run();
    return { ...x, made };
  }
  const others = (f, ...ids) => red(f).filter((t) => !ids.includes(t.id));

  test('one that lists other findings does not (T-2510 on 2026-12-03)', async () => {
    const { f, made } = await goRed((f) => old(f, { input: { depends_on: [dep(f).id] } }));
    const [t] = others(f, made.id);
    assert.ok(t);
    assert.ok(t.meta.findings.includes(KEY));
    assert.equal(readAffectedState(f.ctx).fallback.ticket, t.id);
  });

  test('one that lists them and can be worked does: ready, in progress, in review, in QA, or done and not yet in the tested commit', async () => {
    for (const status of ['ready', 'in_progress', 'review', 'qa', 'done']) {
      const { f, made } = await goRed((f) => {
        const t = old(f, { finding: ALL });
        set(f, t.id, { status });
        if (status === 'done') {
          git(f.root, 'checkout', '-qb', `factory/${t.id}`);
          commit(f, { 'fix.txt': 'f' }, 'fix');
          git(f.root, 'checkout', '-q', 'main');
        }
        return t;
      });
      assert.deepEqual(red(f).map((t) => t.id), [made.id], status);
      assert.equal(readAffectedState(f.ctx).fallback.ticket, made.id, status);
      assert.ok(events(f).some((t) => /already open for it, so no second ticket/.test(t)), status);
    }
  });

  test('one that lists them and cannot be worked does not: blocked, backlog, waiting on work nobody has, or its fix already landed', async () => {
    const cases = {
      blocked: (f, t) => set(f, t.id, { status: 'blocked' }),
      backlog: (f, t) => set(f, t.id, { status: 'backlog' }),
      waits: (f, t) => set(f, t.id, { depends_on: [dep(f).id] }),
      landed: (f, t) => { git(f.root, 'branch', `factory/${t.id}`); set(f, t.id, { status: 'done' }); },
    };
    for (const [name, arrange] of Object.entries(cases)) {
      const { f, made } = await goRed((f) => { const t = old(f, { finding: ALL }); arrange(f, t); return t; });
      assert.equal(others(f, made.id).length, 1, name);
    }
  });

  test('a dependency somebody is working on keeps the ticket workable', async () => {
    const { f, made } = await goRed((f) => {
      const d = dep(f);
      set(f, d.id, { status: 'in_progress' });
      return old(f, { finding: ALL, input: { depends_on: [d.id] } });
    });
    assert.deepEqual(red(f).map((t) => t.id), [made.id]);
  });

  test('only the uncovered findings get a new ticket', async () => {
    const { f, made } = await goRed((f) => old(f, { finding: 'FAILED check' }));
    const [t] = others(f, made.id);
    assert.deepEqual(t.meta.findings, [KEY]);
    assert.match(t.body, new RegExp(`Also red, already listed by ${made.id}`));
  });

  test('two stuck tickets for the same findings: no third, the CEO is told', async () => {
    const { f } = await goRed((f) => {
      for (let i = 0; i < 2; i++) set(f, old(f, { finding: ALL }).id, { status: 'blocked' });
    });
    assert.equal(red(f).length, 2);
    assert.ok(listEntities(f.ctx, 'actions').some((a) => /nobody can work/.test(a.title)));
  });

  test('a Go test is one finding whichever subtest or random id shows it', () => {
    assert.equal(findingKey('FAIL example.com/p TestA/pg18'), findingKey('FAIL example.com/p TestA'));
    assert.equal(findingKey('x_test.go: Connection:431e4e0a-1882-488f-8acd-d60e839788d6  (2 times)'),
      findingKey('x_test.go: Connection:d0d13ca6-ad09-442b-8335-4ddc86bbb2c5'));
  });
});

// `beside_gate: false`: the full run of main and a gate run take turns on the machine, and neither starves the other.
describe('taking turns', () => {
  const turns = (verify = {}) => setup({ verify: { beside_gate: false, max_wait_minutes: 60, max_no_verdict: 2, ...verify } });
  const gateBusy = (d) => { d.gateLanes = [{ ids: ['T-0001'], run: Promise.resolve() }]; };
  const gateDone = (d) => { d.gateLanes = []; };
  const held = (f, d) => d.heldForFullRun(preMergeSettings(f.ctx.config));
  const checking = () => ({ promise: Promise.resolve(), abort: new AbortController() });

  test('overdue: no new gate run starts, the full run follows the gate in flight, and gates are held until it ends', async () => {
    const { f, dispatcher: d, run } = turns();
    await run();
    const sha = commit(f, { 'a.txt': 'a' }, 'Merge T-0001: a');
    gateBusy(d);
    await d.maybeVerifyMain();
    assert.deepEqual([Boolean(d.verifyRun), held(f, d)], [false, false], 'gates keep the machine until the full run is due');
    f.clock.advance(61 * 60_000);
    await d.maybeVerifyMain();
    assert.deepEqual([Boolean(d.verifyRun), held(f, d)], [false, true], 'due: it waits for the gate in flight and no other starts');
    assert.equal(events(f).filter((t) => /the full run of main is due/.test(t)).length, 1);
    await d.maybeVerifyMain();
    assert.equal(events(f).filter((t) => /the full run of main is due/.test(t)).length, 1, 'said once');
    gateDone(d);
    await d.maybeVerifyMain();
    assert.deepEqual([Boolean(d.verifyRun), held(f, d)], [true, true]);
    await d.verifyIdle();
    assert.equal(held(f, d), false);
    assert.equal(readAffectedState(f.ctx).green.sha, sha);
  });

  test('not due: an idle moment while the next gate run is being prepared is not the full run\'s turn', async () => {
    const { f, dispatcher: d, run } = turns();
    await run();
    commit(f, { 'a.txt': 'a' }, 'Merge T-0001: a');
    d.admissionRuns.set('T-0002', checking());
    await run();
    assert.equal(starts(f), 1, 'the gate waits for admitted tickets: the full run does not slip in');
    assert.equal(held(f, d), false);
    f.clock.advance(61 * 60_000);
    await run();
    assert.equal(starts(f), 2, 'due: it takes the idle gate whatever is being prepared');
  });

  test('not due, and nothing on the way to the gate: it uses the idle machine at once', async () => {
    const { f, run } = turns();
    await run();
    commit(f, { 'a.txt': 'a' }, 'Merge T-0001: a');
    await run();
    assert.equal(starts(f), 2);
  });

  test('a merge drain leaves the machine to the full run, whatever is being prepared', async () => {
    const { f, dispatcher: d, run } = turns();
    await run();
    commit(f, { 'a.txt': 'a' }, 'Merge T-0001: a');
    d.admissionRuns.set('T-0002', checking());
    setMergeDrain(f.ctx, { on: true });
    await run();
    assert.equal(starts(f), 2);
  });

  test('the second run of a red commit takes the next turn, though a gate is always wanted', async () => {
    const { f, dispatcher: d, run } = turns({ cooldown_minutes: 15 });
    await run();
    commit(f, { 'violations.txt': finding('broke') }, 'Merge T-0001: broke');
    f.clock.advance(16 * 60_000);
    await run();
    assert.ok(readAffectedState(f.ctx).fallback);
    gateBusy(d);
    await d.maybeVerifyMain();
    assert.equal(held(f, d), false, 'the cooldown is the gate\'s turn');
    f.clock.advance(16 * 60_000);
    await d.maybeVerifyMain();
    assert.equal(held(f, d), true);
    gateDone(d);
    await run();
    assert.equal(starts(f), 3);
    gateBusy(d);
    f.clock.advance(16 * 60_000);
    await d.maybeVerifyMain();
    assert.equal(held(f, d), false, 'red twice: no further run of this commit, nothing to hold for');
  });

  test('a run that cannot finish: one gate turn, a second try, then it claims a turn only every max_wait', async () => {
    const { f, dispatcher: d, run } = turns({ timeout_minutes: 0.01, cooldown_minutes: 15 });
    commit(f, { hang: '1' }, 'hangs');
    await run();
    assert.equal(readAffectedState(f.ctx).noVerdict, 1);
    f.clock.advance(61 * 60_000); // overdue
    gateBusy(d);
    await d.maybeVerifyMain();
    assert.equal(held(f, d), true, 'the first run without a result is tried again after one gate turn');
    gateDone(d);
    await run();
    assert.equal(readAffectedState(f.ctx).noVerdict, 2);
    assert.ok(readAffectedState(f.ctx).fallback);
    gateBusy(d);
    f.clock.advance(16 * 60_000);
    await d.maybeVerifyMain();
    assert.equal(held(f, d), false, 'it cannot finish: the full gate protects main now, so merging goes on');
    f.clock.advance(45 * 60_000); // 61 minutes after the last attempt
    await d.maybeVerifyMain();
    assert.equal(held(f, d), true, 'and it is still tried again, within a bounded time');
  });

  test('a hung full run is stopped by the hung-run detector and counts as no verdict', async () => {
    const { f, run } = setup({ verify: { beside_gate: false, timeout_minutes: 2 }, gate: { stall_minutes: 0.02 } });
    commit(f, { hang: '1' }, 'hangs');
    const began = Date.now();
    await run();
    assert.ok(Date.now() - began < 40_000, 'long before the sleep or the timeout ends');
    assert.equal(readAffectedState(f.ctx).noVerdict, 1);
    assert.ok(events(f).some((t) => /gave no result.*stopped as hung/.test(t)), events(f).join('\n'));
  });

  test('the time limit covers the whole full run, its re-runs included', async () => {
    const { f, run } = setup({ verify: { beside_gate: false, timeout_minutes: 0.05 }, gate: { stall_minutes: 0 } });
    // Red at once, and the re-run of the red job hangs.
    commit(f, { Makefile: `ci: check\n\t@echo "make ci: passed"\ncheck:\n\t@if [ -f again ]; then sleep 60; fi; touch again; echo "${finding('x').trim()}" >&2; false\n` }, 'red, then hangs');
    writeAffectedState(f.ctx, { green: { sha: 'x', findings: [] } });
    const began = Date.now();
    await run();
    assert.ok(Date.now() - began < 40_000);
    assert.equal(readAffectedState(f.ctx).noVerdict, 1);
    assert.ok(events(f).some((t) => /gave no result.*in all/.test(t)), events(f).join('\n'));
  });

  test('a refused train stops being cut up once the full run has waited twice as long as it may', async () => {
    const { f, dispatcher: d, run } = turns();
    await run();
    commit(f, { 'a.txt': 'a' }, 'Merge T-0001: a');
    gateBusy(d);
    await d.maybeVerifyMain();
    const gated = [];
    d.runGate = async (ctx, tickets) => { gated.push(tickets.map((t) => t.id)); return { status: 'conflict', summary: 'stub', members: [], conflicts: [] }; };
    const part = [{ id: 'T-0002', type: 'build' }];
    f.clock.advance(90 * 60_000);
    await d.maybeVerifyMain();
    await d.gateGroup(part, new AbortController().signal, true);
    assert.equal(gated.length, 1, 'due, but not long enough: the train in flight is finished');
    f.clock.advance(31 * 60_000);
    await d.maybeVerifyMain();
    await d.gateGroup(part, new AbortController().signal, true);
    assert.equal(gated.length, 1, 'no further part is gated');
    assert.ok(events(f).some((t) => /T-0002.*the full run of main has waited/.test(t)));
  });
});
