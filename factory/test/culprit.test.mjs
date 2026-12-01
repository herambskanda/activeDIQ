import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bareFinding, blameFindings, classifyFinding, packageDetails, planDrop } from '../lib/culprit.mjs';

const A = { id: 'T-1', files: ['internal/compose/server/directory.go', 'internal/directory/inventory/a_test.go'] };
const B = { id: 'T-2', files: ['internal/platform/rbac/catalog.go', 'tools/ci/ci.mk'] };
const C = { id: 'T-3', files: ['docs/x.md', 'internal/compose/server/other.go'] };

test('classifyFinding names what a finding points at', () => {
  assert.deepEqual(classifyFinding('FAILED fitness'), { kind: 'aggregate' });
  assert.deepEqual(classifyFinding('FAIL github.com/skenzeriq/activediq/internal/platform/rbac'), { kind: 'package', path: 'internal/platform/rbac' });
  assert.deepEqual(classifyFinding('FAIL TestHybridGateEveryBuiltInPermissionClassified'), { kind: 'test' });
  assert.deepEqual(classifyFinding('FAIL lock stuck after the holder died'), { kind: 'test' });
  assert.deepEqual(classifyFinding('internal/compose/server/directory.go: [blueprint §2.5] imports x'), { kind: 'path', path: 'internal/compose/server/directory.go' });
  assert.deepEqual(classifyFinding('internal/directory/accountkind: [ADR-0003 M7] package has no row'), { kind: 'path', path: 'internal/directory/accountkind' });
  assert.deepEqual(classifyFinding('tools/x.go:12: [FF-SP2] bad string'), { kind: 'path', path: 'tools/x.go' });
  assert.equal(classifyFinding('make: *** [tools/ci/ci.mk:80: fitness-merge-order] Error 1').kind, 'other');
  assert.equal(classifyFinding('something odd').kind, 'other');
});

test('bareFinding drops the count suffix the gate appends', () => {
  assert.equal(bareFinding('a/b.go: [x] y  (3 times)'), 'a/b.go: [x] y');
  assert.equal(bareFinding('a/b.go: [x] y  (2 more than the 1 on main)'), 'a/b.go: [x] y');
  assert.equal(bareFinding('a/b.go: [x] y'), 'a/b.go: [x] y');
});

test('a finding in a file only one member changed is that member\'s', () => {
  const plan = planDrop(['internal/compose/server/directory.go: [blueprint §2.5] imports modules/directory', 'FAILED fitness'], [A, B, C]);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.equal(plan.suspect.size, 0);
  assert.deepEqual(plan.keep, ['T-2', 'T-3']);
  assert.equal(plan.ignored, 1);
});

test('a failing package belongs to the one member that changed files in it; test names under it are explained', () => {
  const plan = planDrop([
    'FAIL TestHybridGateEveryBuiltInPermissionClassified',
    'FAIL github.com/skenzeriq/activediq/internal/platform/rbac',
    'FAILED test-go',
  ], [A, B, C]);
  assert.deepEqual([...plan.suspect.keys()], ['T-2'], 'a package failure is only likely: that ticket is gated alone, not refused');
  assert.equal(plan.drop.size, 0);
  assert.deepEqual(plan.keep, ['T-1', 'T-3']);
});

test('a test failure with no package roll-up cannot be blamed', () => {
  assert.equal(planDrop(['FAIL TestSomething'], [A, B]), null);
});

test('a file two members changed is ambiguous, so the train is halved instead', () => {
  const two = [A, { id: 'T-9', files: ['internal/compose/server/directory.go'] }];
  assert.equal(planDrop(['internal/compose/server/directory.go: [blueprint §2.5] x'], two), null);
});

test('findings nobody can be blamed for veto a plan that has no certain culprit', () => {
  assert.equal(planDrop(['some odd finding'], [A, B]), null);
  assert.equal(planDrop(['FAIL github.com/skenzeriq/activediq/internal/platform/rbac', 'cmd/connector: [blueprint §2.7] links store'], [A, B, C]), null, 'a likely suspect plus an unplaced finding: halve');
});

test('with a certain culprit, unplaced findings no longer force a halving: the culprit goes and the rest is gated again once', () => {
  const plan = planDrop(['internal/compose/server/directory.go: [blueprint §2.5] x', 'cmd/connector: [blueprint §2.7] links store'], [A, B, C]);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.deepEqual(plan.keep, ['T-2', 'T-3']);
  assert.deepEqual(plan.residual, ['cmd/connector: [blueprint §2.7] links store']);
});

test('a failing package no member touched is unmapped: the cause may be a dependency', () => {
  const r = blameFindings(['FAIL github.com/skenzeriq/activediq/internal/platform/store'], [A, B, C]);
  assert.equal(r.certain.size + r.likely.size, 0);
  assert.equal(r.unmapped.length, 1);
});

test('a directory finding is blamed on the member that added files under it', () => {
  const m = [{ id: 'T-5', files: ['internal/directory/accountkind/kind.go'] }, B];
  const plan = planDrop(['internal/directory/accountkind: [ADR-0003 M7] package internal/directory/accountkind has no row'], m);
  assert.deepEqual([...plan.drop.keys()], ['T-5']);
  assert.deepEqual(plan.keep, ['T-2']);
});

test('two culprits are both dropped and the rest is kept', () => {
  const plan = planDrop(['internal/compose/server/directory.go: [x] y', 'internal/platform/rbac/catalog.go: [x] y'], [A, B, C]);
  assert.deepEqual([...plan.drop.keys()].sort(), ['T-1', 'T-2']);
  assert.deepEqual(plan.keep, ['T-3']);
});

test('every member blamed leaves nothing to gate again', () => {
  const plan = planDrop(['internal/compose/server/directory.go: [x] y', 'internal/platform/rbac/catalog.go: [x] y'], [A, B]);
  assert.deepEqual(plan.keep, []);
});

test('a train of one, or no findings, is never split', () => {
  assert.equal(planDrop(['internal/compose/server/directory.go: [x] y'], [A]), null);
  assert.equal(planDrop([], [A, B]), null);
});

test('the count suffix does not stop a finding being blamed', () => {
  const plan = planDrop(['internal/compose/server/directory.go: [x] y  (3 times)'], [A, B]);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
});

test('the finding shapes real gate logs print are understood', () => {
  assert.deepEqual(classifyFinding('lab/e2e/boot-lab-server.sh FF-KEY-3 [provider-default]: the KEK provider setting is given'), { kind: 'path', path: 'lab/e2e/boot-lab-server.sh' });
  assert.deepEqual(classifyFinding('./internal/compose/server TestKEKSettingsAreReadOnlyInComposeServer FF-KEY-3 [test-failed]'), { kind: 'package', path: 'internal/compose/server' });
});

test('a ticket with a certain finding is refused even when it also has a likely one', () => {
  const plan = planDrop([
    'internal/compose/server/directory.go: [blueprint §2.5] x',
    'FAIL github.com/skenzeriq/activediq/internal/directory/inventory',
  ], [A, B, C]);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.equal(plan.suspect.size, 0, 'already refused, so not also a suspect');
  assert.deepEqual(plan.keep, ['T-2', 'T-3']);
});

test('a package two members changed files in is ambiguous, so the plan is null', () => {
  assert.equal(planDrop(['FAIL github.com/skenzeriq/activediq/internal/compose/server'], [A, B, C]), null);
});

test('a test failure with no package line next to a blamed finding is residual, not a veto (the rest is gated again in full)', () => {
  const plan = planDrop(['internal/compose/server/directory.go: [blueprint §2.5] x', 'FAIL TestSomethingElse'], [A, B, C]);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.deepEqual(plan.residual, ['FAIL TestSomethingElse']);
  assert.deepEqual(plan.keep, ['T-2', 'T-3']);
});

test('located findings: fitness warnings, compiler lines and detail lines name the file they point at', () => {
  assert.deepEqual(classifyFinding('fitness-objectid: warning: github.com/skenzeriq/activediq/internal/connector/labadmin: <root>/internal/connector/labadmin/labadmin.go:98:17: method Admin.CreateComputer already declared at <root>/internal/connector/labadmin/labadmin.go:81:17'),
    { kind: 'path', path: 'internal/connector/labadmin/labadmin.go', clash: 'Admin.CreateComputer' });
  assert.deepEqual(classifyFinding('internal/connector/labadmin/labadmin.go: method Admin.CreateComputer already declared at internal/connector/labadmin/labadmin.go:81:17'),
    { kind: 'path', path: 'internal/connector/labadmin/labadmin.go', clash: 'Admin.CreateComputer' });
  assert.deepEqual(classifyFinding('internal/x/y.go: undefined: Foo'), { kind: 'path', path: 'internal/x/y.go' });
  assert.deepEqual(classifyFinding('<root>/internal/x/y.go: Foo redeclared in this block'), { kind: 'path', path: 'internal/x/y.go', clash: 'Foo' });
  assert.deepEqual(classifyFinding('callers_test.go: ../../../internal/compose/server/labredial_lab.go:188:28: ReadReplicationStatus referenced outside the reports run path'),
    { kind: 'path', path: 'internal/compose/server/labredial_lab.go' });
  assert.deepEqual(classifyFinding('check_test.go: want no violations; got:'), { kind: 'detail' });
});

const PKG = 'github.com/skenzeriq/activediq/internal/connector/replstatus';
const LOGGED = ['--- FAIL: TestX (0.69s)', '    callers_test.go:58: ../../../internal/compose/server/labredial_lab.go:188:28: referenced outside', 'FAIL', `FAIL\t${PKG}\t0.8s`].join('\n');

test('packageDetails keeps what a failing package printed, and only that', () => {
  const d = packageDetails([`noise line\nok  \tgithub.com/skenzeriq/activediq/internal/a\t0.1s\n${LOGGED}\nok  \tx/b\t1s\n`]);
  assert.deepEqual([...d.keys()], ['internal/connector/replstatus']);
  assert.ok(d.get('internal/connector/replstatus').some((l) => l.includes('labredial_lab.go:188')));
  assert.equal(d.get('internal/connector/replstatus').some((l) => l.includes('noise line')), false, 'the lines before the previous package result are not its output');
  assert.equal(packageDetails([`labredial_lab.go before the command\ngo test ./...\n--- FAIL: T\nFAIL\t${PKG}\t1s\n`]).get('internal/connector/replstatus').some((l) => l.includes('before the command')), false, 'a command line starts a new block');
});

const L = { id: 'T-1', files: ['internal/compose/server/labredial_lab.go'] };
const M = { id: 'T-2', files: ['web/src/a.tsx'] };

test('a failing package whose own output names a file one member changed is that member\'s (certain), though no member touched the package', () => {
  const details = packageDetails([LOGGED]);
  const plan = planDrop([`FAIL ${PKG}`, `FAIL ${PKG} TestX`, 'FAILED test-go'], [L, M], details);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.equal(plan.residual.length, 0);
  assert.deepEqual(plan.keep, ['T-2']);
});

test('without the package output the same failing package cannot be placed, so there is no plan (never a guess)', () => {
  assert.equal(planDrop([`FAIL ${PKG}`, 'FAILED test-go'], [L, M]), null);
  assert.equal(planDrop([`FAIL ${PKG}`], [L, M], packageDetails(['FAIL\tgithub.com/skenzeriq/activediq/internal/connector/replstatus\t1s\n'])), null);
});

test('a package output that names files of two different members blames neither', () => {
  const two = [{ id: 'T-1', files: ['a/one.go'] }, { id: 'T-2', files: ['b/two.go'] }];
  const d = packageDetails([`    t_test.go:5: a/one.go:3: bad\n    t_test.go:6: b/two.go:4: bad\nFAIL\t${PKG}\t1s\n`]);
  assert.equal(planDrop([`FAIL ${PKG}`], two, d), null);
});

test('a package output naming a file of a member does not override a different member that changed the package itself', () => {
  const owner = { id: 'T-3', files: ['internal/connector/replstatus/x.go'] };
  const plan = planDrop([`FAIL ${PKG}`], [L, M, owner], packageDetails([LOGGED]));
  assert.deepEqual([...plan.suspect.keys()], ['T-3'], 'the package owner is gated alone, nobody is refused on this evidence');
  assert.equal(plan.drop.size, 0);
});

test('a failing package is explained by a blamed file: it is that file\'s package, or its output names that file', () => {
  const one = { id: 'T-1', files: ['internal/connector/labadmin/labadmin.go'] };
  const two = { id: 'T-2', files: ['internal/connector/labadmin/labadmin.go'] };
  const clash = 'internal/connector/labadmin/labadmin.go: method Admin.X already declared at internal/connector/labadmin/labadmin.go:81:17';
  const opLog = 'FAIL\tgithub.com/skenzeriq/activediq/tools/fitness/operation\t9s\n';
  const r = blameFindings([clash, 'FAIL github.com/skenzeriq/activediq/internal/connector/labadmin', 'FAIL github.com/skenzeriq/activediq/tools/fitness/operation',
    'FAIL github.com/skenzeriq/activediq/internal/platform/store'], [one, M, two],
  packageDetails([`    o2_test.go:361: /w/cand/internal/connector/labadmin/labadmin.go:98:17: method X already declared\n${opLog}`]));
  assert.equal(r.explained, 2, 'the culprit file\'s own package (two owners), and a package whose output names the culprit file');
  assert.deepEqual(r.unmapped, ['FAIL github.com/skenzeriq/activediq/internal/platform/store'], 'an unrelated package stays unexplained');
});

test('interaction: the same declaration in a file two members changed sends the LATER member back, nobody is refused', () => {
  const a = { id: 'T-1', files: ['internal/connector/labadmin/labadmin.go'] };
  const b = { id: 'T-2', files: ['docs/x.md'] };
  const c = { id: 'T-3', files: ['internal/connector/labadmin/labadmin.go'] };
  const plan = planDrop(['internal/connector/labadmin/labadmin.go: method Admin.CreateComputer already declared at internal/connector/labadmin/labadmin.go:81:17'], [a, b, c]);
  assert.equal(plan.drop.size, 0);
  assert.deepEqual([...plan.interaction.entries()], [['T-3', { with: ['T-1'], file: 'internal/connector/labadmin/labadmin.go', ident: 'Admin.CreateComputer' }]]);
  assert.deepEqual(plan.keep, ['T-1', 'T-2']);
});

test('a duplicate declaration in a file ONE member changed is that member\'s own fault (certain, refused with a strike)', () => {
  const a = { id: 'T-1', files: ['internal/x/y.go'] };
  const plan = planDrop(['internal/x/y.go: Foo redeclared in this block'], [a, M]);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.equal(plan.interaction.size, 0);
});

test('a plain two-owner finding that is not a declaration clash stays ambiguous', () => {
  const a = { id: 'T-1', files: ['internal/x/y.go'] };
  const b = { id: 'T-2', files: ['internal/x/y.go'] };
  assert.equal(planDrop(['internal/x/y.go: undefined: Foo'], [a, b]), null);
});

test('a ticket with a certain finding and a clash is refused, not sent back for free', () => {
  const a = { id: 'T-1', files: ['internal/x/y.go', 'p/q.go'] };
  const b = { id: 'T-2', files: ['internal/x/y.go'] };
  const plan = planDrop(['internal/x/y.go: Foo redeclared in this block', 'p/q.go: [x] y'], [a, b]);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.deepEqual([...plan.interaction.keys()], ['T-2']);
  const later = planDrop(['internal/x/y.go: Foo redeclared in this block', 'p/q.go: [x] y'], [b, a]);
  assert.deepEqual([...later.drop.keys()], ['T-1']);
  assert.equal(later.interaction.size, 0, 'the later member is already refused with a strike');
});
