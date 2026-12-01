import { test } from 'node:test';
import assert from 'node:assert/strict';
import { isSharedFile, bareFinding, blameFindings, classifyFinding, clashCandidates, diffAddsDeclaration, packageDetails, planDrop } from '../lib/culprit.mjs';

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
  assert.deepEqual(classifyFinding('internal/x/y.go: undefined: Foo'), { kind: 'path', path: 'internal/x/y.go', soft: true });
  assert.deepEqual(classifyFinding('<root>/internal/x/y.go: Foo redeclared in this block'), { kind: 'path', path: 'internal/x/y.go', clash: 'Foo' });
  assert.deepEqual(classifyFinding('callers_test.go: ../../../internal/compose/server/labredial_lab.go:188:28: ReadReplicationStatus referenced outside the reports run path'),
    { kind: 'path', path: 'internal/compose/server/labredial_lab.go' });
  assert.deepEqual(classifyFinding('check_test.go: want no violations; got:'), { kind: 'detail' });
});

const BOTH = { adds: () => true }; // both members add the declaration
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
  packageDetails([`    o2_test.go:361: /w/.premerge/cand-x/internal/connector/labadmin/labadmin.go:98:17: method X already declared\n${opLog}`]), BOTH);
  assert.equal(r.explained, 2, 'the culprit file\'s own package (two owners), and a package whose output names the culprit file');
  assert.deepEqual(r.unmapped, ['FAIL github.com/skenzeriq/activediq/internal/platform/store'], 'an unrelated package stays unexplained');
});

test('interaction: the same declaration in a file two members changed sends the LATER member back, nobody is refused', () => {
  const a = { id: 'T-1', files: ['internal/connector/labadmin/labadmin.go'] };
  const b = { id: 'T-2', files: ['docs/x.md'] };
  const c = { id: 'T-3', files: ['internal/connector/labadmin/labadmin.go'] };
  const plan = planDrop(['internal/connector/labadmin/labadmin.go: method Admin.CreateComputer already declared at internal/connector/labadmin/labadmin.go:81:17'], [a, b, c], new Map(), BOTH);
  assert.equal(plan.drop.size, 0);
  assert.deepEqual([...plan.interaction.entries()], [['T-3', { with: ['T-1'], file: 'internal/connector/labadmin/labadmin.go', ident: 'Admin.CreateComputer' }]]);
  assert.deepEqual(plan.keep, ['T-1', 'T-2']);
});

test('a duplicate declaration in a file ONE member changed is that member\'s own fault (certain, refused with a strike)', () => {
  const a = { id: 'T-1', files: ['internal/x/y.go'] };
  const plan = planDrop(['internal/x/y.go: Foo redeclared in this block'], [a, M], new Map(), BOTH);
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
  const plan = planDrop(['internal/x/y.go: Foo redeclared in this block', 'p/q.go: [x] y'], [a, b], new Map(), BOTH);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.deepEqual([...plan.interaction.keys()], ['T-2']);
  const later = planDrop(['internal/x/y.go: Foo redeclared in this block', 'p/q.go: [x] y'], [b, a], new Map(), BOTH);
  assert.deepEqual([...later.drop.keys()], ['T-1']);
  assert.equal(later.interaction.size, 0, 'the later member is already refused with a strike');
});

// ---- review fixes (step 2a follow-up) ----
const CLASH = 'internal/connector/labadmin/labadmin.go: method Admin.CreateComputer already declared at internal/connector/labadmin/labadmin.go:81:17';
const GOMOD = 'go.mod: F2 (ADR-0001 rule 2): CGO_ENABLED=0 go build ./... fails for linux/amd64:';
const LAB = (id) => ({ id, files: ['internal/connector/labadmin/labadmin.go'] });

test('H2: go.mod, generated and knowledge files never give certain ownership: the member that changed go.mod is not dropped for a build-failure header', () => {
  const a = { id: 'T-A', files: ['go.mod', 'go.sum'] };
  const plan = planDrop([GOMOD, CLASH], [a, LAB('T-B'), LAB('T-C')], new Map(), BOTH);
  assert.equal(plan.drop.size, 0, 'T-A is not refused');
  assert.equal(plan.suspect.size, 0);
  assert.deepEqual([...plan.interaction.keys()], ['T-C']);
  assert.deepEqual(plan.keep, ['T-A', 'T-B']);
  assert.deepEqual(plan.residual, [GOMOD], 'the header is unplaced, not blamed');
  for (const f of ['go.sum', 'Makefile', 'tools/ci/ci.mk', 'tools/ci/proof.sh', 'internal/x/owners.gen.tsv', 'internal/x/modules.gen.go', 'api/v1/foo.gen.go', 'knowledge/a/b.md', 'tools/x/rules.mk']) {
    assert.equal(planDrop([`${f}: F2 (ADR-0001 rule 2): something`], [{ id: 'T-A', files: [f] }, M]), null, f);
  }
});

test('M2: a clash is an interaction only when BOTH members add the declaration', () => {
  const f = [CLASH];
  assert.equal(planDrop(f, [LAB('T-1'), LAB('T-2')]), null, 'unknown: no strike-free route and no guess');
  assert.equal(planDrop(f, [LAB('T-1'), LAB('T-2')], new Map(), { adds: () => false }), null);
  const onlyLater = planDrop(f, [LAB('T-1'), LAB('T-2')], new Map(), { adds: (id) => id === 'T-2' });
  assert.deepEqual([...onlyLater.drop.keys()], ['T-2'], 'only T-2 adds it: its own fault, an ordinary strike');
  assert.equal(onlyLater.interaction.size, 0);
  assert.equal(planDrop(f, [LAB('T-1'), LAB('T-2')], new Map(), BOTH).interaction.size, 1);
});

test('diffAddsDeclaration and clashCandidates read the declaration out of a -U0 diff', () => {
  assert.equal(diffAddsDeclaration('+func (a *Admin) CreateComputer(x int) {\n', 'Admin.CreateComputer'), true);
  assert.equal(diffAddsDeclaration('+func Dup() {}\n', 'Dup'), true);
  assert.equal(diffAddsDeclaration('-func (a *Admin) CreateComputer() {\n+\treturn CreateComputerX\n', 'Admin.CreateComputer'), false);
  assert.equal(diffAddsDeclaration('+// CreateComputer docs\n', 'Admin.CreateComputer'), false);
  assert.deepEqual(clashCandidates([CLASH, CLASH, 'FAILED x']), [{ file: 'internal/connector/labadmin/labadmin.go', ident: 'Admin.CreateComputer' }]);
});

test('L1: a hostile 200 KB line is classified and scanned in milliseconds', () => {
  const evil = `a.go: ${'../'.repeat(70000)}x`;
  const t0 = performance.now();
  assert.equal(classifyFinding(evil).kind, 'other');
  assert.equal(classifyFinding(`x_test.go: ${'../'.repeat(70000)}`).kind, 'other');
  const d = new Map([['internal/a', [evil, `${'a/'.repeat(100000)}z.go:1`]]]);
  planDrop([`FAIL github.com/skenzeriq/activediq/internal/a`, 'internal/b/y.go: [x] y'], [{ id: 'T-1', files: ['internal/b/y.go'] }, M], d);
  assert.ok(performance.now() - t0 < 200, `took ${performance.now() - t0} ms`);
});

test('M1: a goroutine dump or stack frame with an absolute path that merely ends like a changed file blames nobody', () => {
  const root = { id: 'T-1', files: ['main.go'] };
  const dump = ['goroutine 1 [running]:', 'main.main()', '\t/usr/local/src/cmd/foo/main.go:12 +0x1d', `FAIL\t${PKG}\t0.1s`].join('\n');
  assert.equal(planDrop([`FAIL ${PKG}`], [root, M], packageDetails([dump])), null, 'a root-level main.go is not /x/cmd/foo/main.go');
  const deep = { id: 'T-1', files: ['cmd/foo/main.go'] };
  assert.equal(planDrop([`FAIL ${PKG}`], [deep, M], packageDetails([dump])), null, 'a suffix of an absolute path outside the gate scratch tree is not the changed file');
  const scratch = `    x_test.go:5: /h/.premerge/cand-train-T-1+T-2-1-ab/cmd/foo/main.go:12: bad\nFAIL\t${PKG}\t0.1s`;
  assert.deepEqual([...planDrop([`FAIL ${PKG}`], [deep, M], packageDetails([scratch])).drop.keys()], ['T-1'], 'the gate\'s own scratch path is exact');
});

test('M1: an undefined symbol may be another member\'s removal: likely (gated alone, no strike), not certain', () => {
  const user = { id: 'T-1', files: ['internal/x/use.go'] };
  const remover = { id: 'T-2', files: ['internal/x/lib.go'] };
  const plan = planDrop(['internal/x/use.go: undefined: Foo'], [user, remover]);
  assert.equal(plan.drop.size, 0);
  assert.deepEqual([...plan.suspect.keys()], ['T-1']);
  for (const msg of ['cannot use x (variable of type int) as string value', 'a.B has no field or method C', 'not enough arguments in call to f']) {
    assert.equal(planDrop([`internal/x/use.go: ${msg}`], [user, remover]).drop.size, 0, msg);
  }
  const alone = planDrop(['internal/x/use.go: undefined: Foo'], [user, M]);
  assert.deepEqual([...alone.drop.keys()], ['T-1'], 'nobody else changed Go code: its own fault');
  // the same through a package's own output
  const out = `    use_test.go:5: internal/x/use.go:9:2: undefined: Foo\nFAIL\tgithub.com/skenzeriq/activediq/internal/y\t1s`;
  const viaPkg = planDrop(['FAIL github.com/skenzeriq/activediq/internal/y'], [user, remover], packageDetails([out]));
  assert.equal(viaPkg, null, 'a soft error through a package roll-up is no certain evidence either');
});

test('(a) suspects only plus an unplaced finding still returns null: the veto that remains', () => {
  const pkg = 'FAIL github.com/skenzeriq/activediq/internal/platform/rbac';
  assert.ok(planDrop([pkg], [A, B, C]));
  assert.equal(planDrop([pkg, 'some odd finding'], [A, B, C]), null);
});

test('F4: generated, proto, nested lock and build files at any depth never give ownership', () => {
  for (const f of ['web/src/api/schema.gen.d.ts', 'internal/proto/x/v1/x.pb.go', 'internal/proto/x/v1/x_grpc.pb.go', 'web/package-lock.json', 'tools/playwright/package-lock.json',
    'tools/apitools/go.mod', 'tools/vulntools/go.sum', 'garage/go.mod', 'web/Makefile', 'lab/sub/rules.mk', 'tools/ci/x.sh', 'package-lock.json']) {
    assert.ok(isSharedFile(f), f);
  }
  for (const f of ['internal/x/y.go', 'web/src/app/a.tsx', 'tools/fitness/stack/check.go', 'docs/gomod.md']) assert.ok(!isSharedFile(f), f);
  assert.equal(planDrop(['tools/apitools/go.mod: F2 (ADR-0001 rule 2): x'], [{ id: 'T-A', files: ['tools/apitools/go.mod'] }, M]), null);
});

test('M1 pin: the token /x/cmd/foo/main.go is not a changed root-level main.go', () => {
  const root = { id: 'T-1', files: ['main.go'] };
  const d = packageDetails([`    t_test.go:5: /x/cmd/foo/main.go:12: boom\nFAIL\t${PKG}\t0.1s`]);
  assert.equal(planDrop([`FAIL ${PKG}`], [root, M], d), null);
});
