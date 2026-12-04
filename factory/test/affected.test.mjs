// The affected-only gate's planner (ADR-0012 amendment A1): what a change selects, and that anything it does not
// understand selects everything. The fixture is a small Go module with its own Makefile.
import test, { before, describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { ciJobs, describePlan, JOBS, planAffected, planChanges, readTree } from '../lib/affected.mjs';
import { declarations, resolveLiteral, treeIndex } from '../lib/goinputs.mjs';
import { parseMakeDatabase } from '../lib/makedb.mjs';
import { commitAll, git, initRepo, REAL_FACTORY } from './helpers.mjs';

const ARGV = ['make', '-k', '-j3', '-O', 'ci'];
const MAKEFILE = `include tools/ci/ci.mk\n`;
const CI_MK = `GO_TEST_PKGS ?= ./...
ci: fitness-modules ci-fast ci-full
\t@echo "make ci: passed"
ci-fast: lint-go test
\t@echo ok
test: test-go test-web
ci-full: fitness-disclosure fitness-search ci-proof secrets-scan brand-new-check
\t@echo ok
fitness-modules:
\ttrue
lint-go:
\ttrue
test-go: web-install
\techo $(GO_TEST_PKGS)
web-install:
\ttrue
test-web:
\ttrue
fitness-disclosure:
\ttrue
fitness-search:
\ttrue $(SEARCH_FLAGS)
ci-proof:
\ttrue
secrets-scan:
\ttrue
brand-new-check:
\ttrue
`;

const files = {
  'go.mod': 'module example.com/m\n\ngo 1.22\n',
  Makefile: MAKEFILE,
  'tools/ci/ci.mk': CI_MK,
  'tools/ci/proof.sh': 'cp knowledge/architecture/contract.md "$tmp/"\n',
  'internal/low/low.go': 'package low\n\nfunc N() int { return 1 }\n',
  'internal/low/low_test.go': 'package low\n\nimport "testing"\n\nfunc TestN(t *testing.T) { N() }\n',
  'internal/mid/mid.go': 'package mid\n\nimport "example.com/m/internal/low"\n\nfunc N() int { return low.N() }\n',
  'internal/mid/mid_test.go': 'package mid\n\nimport "testing"\n\nfunc TestN(t *testing.T) { N() }\n',
  'internal/lone/lone.go': 'package lone\n\n// "../../knowledge/runbook.md" in a comment is no read.\nvar Msg = "internal/low is not read"\n',
  'internal/lone/lone_test.go': 'package lone\n\nimport "testing"\n\nfunc TestMsg(t *testing.T) {}\n',
  'internal/lone/testdata/a.json': '{}\n',
  'internal/doc/doc_test.go': `package doc

import (
	"os"
	"testing"
)

func read(t *testing.T) { os.ReadFile("../../knowledge/runbook.md") }

func TestRunbook(t *testing.T) { read(t) }

func TestOther(t *testing.T) {}
`,
  'internal/scan/scan_test.go': `package scan

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestNoDebug(t *testing.T) {
	filepath.WalkDir("../..", func(p string, d fs.DirEntry, err error) error {
		_ = strings.HasSuffix(p, ".go")
		return nil
	})
}

func TestFixture(t *testing.T) {
	root := t.TempDir()
	_ = filepath.Join(root, "internal", "low", "low.go")
}
`,
  'tools/fitness/disclosure/main.go': 'package main\n\nconst file = "SECURITY.md"\n\nfunc main() {}\n',
  'tools/fitness/search/main.go': 'package main\n\nconst bound = "./internal/mid"\n\nfunc main() {}\n',
  'knowledge/runbook.md': 'x\n',
  'knowledge/notes.md': 'x\n',
  'knowledge/architecture/contract.md': 'x\n',
  'SECURITY.md': 'x\n',
  'web/src/app.ts': 'export {};\n',
};

let dir;
let tree;
before(async () => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'affected-')));
  initRepo(dir);
  for (const [f, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), text);
  }
  commitAll(dir, 'fixture');
  tree = await readTree(dir);
});

const plan = (...paths) => planChanges(tree, paths.map((p) => (typeof p === 'string' ? { status: 'M', path: p } : p)), ARGV);

describe('which Go tests a change affects', () => {
  test('a source file: its package and everything that imports it', () => {
    const p = plan('internal/low/low.go');
    assert.deepEqual(p.goPackages, ['internal/low', 'internal/mid']);
  });
  test('a test file or testdata: only its own package', () => {
    assert.deepEqual(plan('internal/low/low_test.go').goPackages, ['internal/low']);
    assert.deepEqual(plan('internal/lone/testdata/a.json').goPackages, ['internal/lone']);
  });
  test('a file outside every package that one test reads: that test alone', () => {
    const p = plan('knowledge/runbook.md');
    assert.deepEqual(p.goPackages, []);
    assert.deepEqual(p.goOnly, { 'internal/doc': ['TestRunbook'] });
  });
  test('a walk of the repository over Go files runs for any Go change, its fixture-only neighbour does not', () => {
    const p = plan('internal/lone/lone.go');
    assert.deepEqual(p.goOnly, { 'internal/scan': ['TestNoDebug'] });
    assert.equal(plan('knowledge/notes.md').goOnly['internal/scan'], undefined);
  });
  test('a file no test reads selects no Go test, and test-go is left out', () => {
    const p = plan('knowledge/notes.md');
    assert.ok(!p.jobs.includes('test-go'), p.jobs.join(' '));
    assert.ok(!p.argv.some((a) => a.startsWith('GO_TEST_PKGS=')));
  });
  test('reads recorded by the full run of main are added', () => {
    const p = planChanges(tree, [{ status: 'M', path: 'knowledge/notes.md' }], ARGV, { learned: { 'internal/lone': ['knowledge/notes.md'] } });
    assert.deepEqual(p.goPackages, ['internal/lone']);
  });
});

describe('what runs everything', () => {
  for (const [name, change] of [
    ['go.mod', 'go.mod'], ['the Makefile', 'Makefile'], ['an .mk file', 'lab/lab.mk'], ['tools/ci', 'tools/ci/proof.sh'],
    ['an unknown top-level directory', 'newthing/a.txt'], ['an unknown top-level file', 'Dockerfile'],
    ['a file under internal/ that no package and no test accounts for', { status: 'A', path: 'internal/stray.cfg' }],
  ]) {
    test(name, () => {
      const p = plan(change);
      assert.equal(p.full, true, describePlan(p));
      assert.deepEqual(p.argv, ARGV);
    });
  }
  test('a gate command that is not make', () => {
    assert.equal(planChanges(tree, [], ['node', 'check.mjs']).full, true);
  });
});

describe('which jobs run', () => {
  test('a job no rule knows always runs, so does what is always run', () => {
    const p = plan('knowledge/notes.md');
    assert.deepEqual(p.jobs, ['secrets-scan', 'brand-new-check']);
  });
  test('rule checks run when something they read changed', () => {
    assert.ok(plan('SECURITY.md').jobs.includes('fitness-disclosure'));
    assert.ok(!plan('internal/low/low.go').jobs.includes('fitness-disclosure'));
    assert.ok(plan('web/src/app.ts').jobs.includes('test-web'));
    assert.ok(!plan('web/src/app.ts').jobs.includes('lint-go'));
  });
  test('the proofs run for a gate tool or a file proof.sh copies, not for product code', () => {
    assert.ok(plan('tools/fitness/search/main.go').jobs.includes('ci-proof'));
    assert.ok(plan('knowledge/architecture/contract.md').jobs.includes('ci-proof'));
    assert.ok(!plan('internal/low/low.go').jobs.includes('ci-proof'));
  });
  test('bound tests run only when a package they live in can have changed', () => {
    assert.ok(plan('internal/lone/lone.go').argv.includes('SEARCH_FLAGS=-static-only'));
    assert.ok(!plan('internal/low/low.go').argv.includes('SEARCH_FLAGS=-static-only')); // internal/mid imports it
  });
  test('the argv is make with the flags kept, the package lists and the chosen jobs', () => {
    const p = plan('internal/low/low.go');
    assert.deepEqual(p.argv.slice(0, 4), ['make', '-k', '-j3', '-O']);
    assert.ok(p.argv.includes('GO_TEST_PKGS=./internal/low ./internal/mid'));
    assert.ok(p.argv.includes('lint-go') && p.argv.includes('test-go') && !p.argv.includes('ci'));
  });
  test('a removed file still counts as read', async () => {
    git(dir, 'rm', '-q', 'knowledge/runbook.md');
    git(dir, 'commit', '-qm', 'remove');
    const p = await planAffected({ dir, base: 'HEAD^', argv: ARGV });
    assert.deepEqual(p.goOnly, { 'internal/doc': ['TestRunbook'] });
    git(dir, 'reset', '-q', '--hard', 'HEAD^');
  });
});

describe('this repository', () => {
  test('every job of make ci has a rule saying what it reads', () => {
    let db;
    try { db = execFileSync('make', ['-pRrq', ':'], { cwd: path.join(REAL_FACTORY, '..'), encoding: 'utf8', maxBuffer: 1 << 27 }); } catch (err) { db = err.stdout; }
    const jobs = ciJobs(parseMakeDatabase(db), ['ci']);
    assert.ok(jobs.length > 40, jobs.join(' '));
    assert.deepEqual(jobs.filter((j) => !JOBS[j]), []);
  });
  test('the reads that are known to matter are found', async () => {
    const real = await readTree(path.join(REAL_FACTORY, '..'));
    const only = (f) => { const p = planChanges(real, [{ status: 'M', path: f }], ARGV); return { ...Object.fromEntries(p.goPackages.map((d) => [d, ['(all)']])), ...p.goOnly }; };
    const has = (f, pkg, name) => { const o = only(f)[pkg]; assert.ok(o && (o[0] === '(all)' || !name || o.includes(name)), `${f} must run ${pkg} ${name ?? ''}: ${JSON.stringify(o)}`); };
    has('knowledge/development/runbooks/upgrade.md', 'internal/compose/server', 'TestUpgradeRunbookKeepsKeysOutOfTheBackup');
    has('knowledge/development/runbooks/upgrade.md', 'internal/platform/store/preflight');
    has('knowledge/development/decisions/0005-operation-pipeline-and-audit-trail.md', 'internal/platform/operation', 'TestTableMatchesADR');
    has('lab/seed/synth-candidates.sql', 'internal/directory/inventory');
    has('internal/platform/apihost/spec/openapi.gen.json', 'internal/modules/uiprefs');
    has('api/openapi/shared/problems.yaml', 'internal/platform/authn');
    has('packaging/windows/agent/Agent.wxs', 'cmd/agentsetup');
    has('migrations/0001_tenant_tenants.sql', 'internal/compose/server');
    for (const [pkg, name] of [
      ['internal/connector/replstatus', 'TestOnlyReportsRunPathCallsReadReplicationStatus'], ['internal/connector/write', 'TestNoWriteCallOutsideTheGuard'],
      ['internal/platform/authn/tenantref', 'TestOnlyPermittedFilesImportTenantref'], ['internal/directory/attr/unicodepwd', 'TestNoLDAPDebug'],
      ['internal/platform/agentpolicy/signer', 'TestP8OnlyTheSignerReachesThePolicyPrivateKey'], ['internal/platform/updateverify', 'TestAC8NoSecondVerifier'],
      ['internal/directory/inventory', 'Test_AN1_nothing_outside_the_migration_writes_the_edge_table'], ['internal/compose/server', 'TestKEKSettingsAreReadOnlyInComposeServer'],
    ]) has('internal/platform/htmlx/htmlx.go', pkg, name);
  });
});

describe('the files the repair of main added', () => {
  let real;
  before(async () => { real = await readTree(path.join(REAL_FACTORY, '..')); });
  const plan = (f) => planChanges(real, [{ status: 'M', path: f }], ARGV);
  const runs = (f, ...jobs) => { const p = plan(f); assert.ok(p.full || jobs.every((j) => p.jobs.includes(j)), `${f} must run ${jobs.join(', ')}: ${p.jobs.join(' ')}`); return p; };
  const tests = (f, pkg) => { const p = runs(f, 'test-go'); assert.ok(p.full || p.goPackages.includes(pkg), `${f} must run the tests of ${pkg}: ${p.goPackages.join(' ')}`); };

  test('a golden descriptor runs the proto check, its tests and the proofs', () => {
    const f = 'tools/fitness/proto/golden/activediq.connector.v1.json';
    runs(f, 'fitness-proto', 'ci-proof');
    tests(f, 'tools/fitness/proto');
  });
  test('the tunnel server runs its tests', () => tests('internal/compose/server/fleettunnel.go', 'internal/compose/server'));
  test('the conformance suite and the server half of its remote target run the profile check, whose P3 row runs them', () => {
    for (const f of ['internal/compose/conformancehost/host.go', 'internal/connector/conformance/conformance.go', 'internal/compose/connector/conformance_lab_test.go']) {
      assert.ok(real.allFiles.includes(f), f);
      runs(f, 'fitness-profiles');
    }
  });
  test('the template database and the slot pool run the packages that use them', () => {
    for (const f of ['internal/platform/store/storetest/storetest.go', 'internal/testlab/harnessdocker/slots.go']) tests(f, 'internal/platform/jobs');
    runs('tools/fitness/pgharness/pgharness.go', 'fitness-tenancy', 'fitness-domain-keys');
  });
  test('the Samba lab runs the profile check, whose connector conformance row boots it', () => {
    for (const f of ['lab/docker-compose.yml', 'lab/samba/entrypoint.sh', 'lab/seed/synth-candidates.sql', 'lab/bin/lab-env']) {
      assert.ok(real.allFiles.includes(f), f);
      runs(f, 'fitness-profiles');
    }
  });
  test('the lab make file runs everything', () => assert.equal(plan('lab/lab.mk').full, true));
});

test('source is split into declarations without being misled by strings and comments', () => {
  const d = declarations('package x\n\n// func no()\nconst s = `\nfunc alsoNot() {}\n`\n\nfunc F() { _ = "a//b" }\n');
  assert.deepEqual(d.map((x) => x.kind), ['head', 'const', 'func']);
  assert.deepEqual(d[2].strings, ['a//b']);
});

test('literals resolve to paths of the tree only', () => {
  const i = treeIndex(['knowledge/a/b.md', 'internal/p/p.go', 'SECURITY.md']);
  assert.deepEqual(resolveLiteral('../../knowledge/a/b.md', 'internal/p', i), { path: 'knowledge/a/b.md' });
  assert.deepEqual(resolveLiteral('../..', 'internal/p', i), { root: true });
  assert.deepEqual(resolveLiteral('../../', 'internal/p', i), { root: true });
  assert.deepEqual(resolveLiteral('knowledge/a/*.md', 'internal/p', i), { path: 'knowledge/a' });
  assert.equal(resolveLiteral('knowledge/missing.md', 'internal/p', i), null);
  assert.equal(resolveLiteral('..', 'internal/p', i), null);
});
