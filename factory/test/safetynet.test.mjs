// The full run of main behind the affected-only gate: when it is green, when it sends the factory back to the full
// gate, what ticket it raises, and what a timeout or a killed run does (ADR-0012 amendment A1).
import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { readAffectedState } from '../lib/affectedstate.mjs';
import { completeBaselineFor, gateEnv, preMergeSettings } from '../lib/premerge.mjs';
import { postMergeVerifySettings } from '../lib/postmerge.mjs';
import { listEntities, readRecentEvents } from '../lib/store.mjs';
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
    assert.throws(() => postMergeVerifySettings({ dispatcher: { post_merge_verify: { max_no_verdict: 0 } } }), /at least 1/);
  });
});
