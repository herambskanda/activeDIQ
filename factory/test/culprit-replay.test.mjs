// Step 2a: the real refused trains the culprit finder gave up on (fixtures copied from the gate logs under
// factory/state/premerge/; the test never reads the real logs). Each test states what the plan was before
// (halving) and what it is now.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { packageDetails, planDrop } from '../lib/culprit.mjs';
import { newFindings } from '../lib/premerge.mjs';

const BOTH = { adds: () => true }; // both T-1113 and T-1555 add Admin.CreateComputer (confirmed from their diffs by the dispatcher)
const load = (name) => JSON.parse(fs.readFileSync(fileURLToPath(new URL(`./fixtures/culprit/${name}`, import.meta.url)), 'utf8'));
const detailsOf = (fx) => packageDetails([fx.log.join('\n')]);

test('2026-12-01 T-1421 train: T-0847 is dropped (certain), the other four are gated again once', () => {
  const fx = load('train-t1421.json');
  assert.equal(fx.findings.length, 9, 'the nine new findings of the refused train');
  // Before (d04dd3378): the two package FAILs no member changed were unmapped, so the plan was null and the train was halved.
  // Now, even from the findings alone, the F2 line and the callers_test detail line name labredial_lab.go (only T-0847):
  const bare = planDrop(fx.findings, fx.members);
  assert.deepEqual([...bare.drop.keys()], ['T-0847']);
  assert.ok(bare.residual.every((r) => /^FAIL github\.com\//.test(r) || r.startsWith('check_test.go')), 'only the package roll-ups are left unplaced without the log');
  // With the package output from the gate log every finding is placed:
  const plan = planDrop(fx.findings, fx.members, detailsOf(fx));
  assert.deepEqual([...plan.drop.keys()], ['T-0847']);
  assert.equal(plan.suspect.size + plan.interaction.size, 0);
  assert.deepEqual(plan.keep, ['T-1421', 'T-2530', 'T-2558', 'T-1768']);
  assert.deepEqual(plan.residual, [], 'every finding is placed');
});

test('2026-11-30 T-1113/T-1555 train: both added Admin.CreateComputer; the later T-1555 goes back with no strike, four are gated again', () => {
  const fx = load('train-labadmin-clash.json');
  // Before: labadmin.go was changed by two members, the package FAIL was owned by two, so the plan was null and 3 more runs were spent.
  const plan = planDrop(fx.findings, fx.members, detailsOf(fx), BOTH);
  assert.equal(plan.drop.size, 0, 'nobody is refused for an interaction');
  assert.deepEqual([...plan.interaction.keys()], ['T-1555']);
  assert.deepEqual(plan.interaction.get('T-1555'), { with: ['T-1113'], file: 'internal/connector/labadmin/labadmin.go', ident: 'Admin.CreateComputer' });
  assert.deepEqual(plan.keep, ['T-1113', 'T-1491', 'T-1527', 'T-1580']);
  assert.ok(plan.explained >= 2, `the labadmin package and the operation package are explained (${plan.explained})`);
  // What is left unplaced is only the build fan-out (go.mod F2 headers and tool lines): tolerated because a drop exists.
  assert.ok(plan.residual.length > 0);
});

test('the compiler/fitness warning lines of the same incident (the gate dropped it as not reproduced) give the same plan on their own', () => {
  const fx = load('train-labadmin-clash.json');
  const warn = 'fitness-objectid: warning: github.com/skenzeriq/activediq/internal/connector/labadmin: <root>/internal/connector/labadmin/labadmin.go:98:17: method Admin.CreateComputer already declared at <root>/internal/connector/labadmin/labadmin.go:81:17';
  for (const findings of [[warn], [warn, 'FAILED fitness-objectid']]) {
    const plan = planDrop(findings, fx.members, new Map(), BOTH);
    assert.deepEqual([...plan.interaction.keys()], ['T-1555']);
    assert.deepEqual(plan.keep, ['T-1113', 'T-1491', 'T-1527', 'T-1580']);
  }
});

test('2026-11-30 T-0851 train: the _windows files are only T-0851\'s; the stack package FAIL no member changed is explained', () => {
  const fx = load('train-t0851-windows.json');
  const plan = planDrop(fx.findings, fx.members, detailsOf(fx));
  assert.deepEqual([...plan.drop.keys()], ['T-0851']);
  assert.deepEqual(plan.keep, ['T-2548', 'T-1365', 'T-1580']);
  assert.deepEqual(plan.residual, []);
  assert.ok(plan.explained + plan.ignored >= 1);
});

test('2026-11-29 T-0447 train (agent-host A4 import closure): nothing names a member file, so it is still halved (no guess)', () => {
  const findings = [
    'FAIL A4: agent closure imports github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1, which is not on the allowlist tools/fitness/agenthost/closure-allow.txt (review what it can reach, then add it there) (GOOS=windows)',
    'FAILED fitness-agent-host',
    'check_test.go: A4: [agent closure imports github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1, which is not on the allowlist tools/fitness/agenthost/closure-allow.txt (review what it can reach, then add it there) (GOOS=windows)]',
    'FAIL github.com/skenzeriq/activediq/tools/fitness/agenthost TestRunOnRepositoryTreeIsConsistent',
    'FAIL github.com/skenzeriq/activediq/tools/fitness/agenthost',
    'FAILED test-go',
  ];
  const members = [{ id: 'T-2179', files: ['internal/x/a.go'] }, { id: 'T-0447', files: ['internal/connector/ad/b.go'] }];
  assert.equal(planDrop(findings, members), null);
});

test('known-red findings of main are excluded before the plan and stay excluded (T-1421: main was red with 12 known findings)', () => {
  const fx = load('train-t1421.json');
  const head = new Map(fx.everything.map((k) => [k, 1]));
  const base = new Map(fx.known.map((k) => [k, 1]));
  assert.ok(fx.known.length > 0 && fx.known.some((k) => /activation table/.test(k)));
  const fresh = newFindings(base, head).map((f) => f.key);
  assert.deepEqual(fresh.sort(), [...fx.findings].sort(), 'what the gate hands to the plan is exactly the new findings');
  assert.ok(!fresh.some((k) => fx.known.includes(k)));
});
