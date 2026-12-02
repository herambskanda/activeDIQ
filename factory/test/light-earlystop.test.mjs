// Merge plan 5.11: the light filter stops at once when a quick check fails in a way main does not, and a stopped-early run
// can never turn into a pass. These run the real factory/bin/light-filter.sh in a small repo with a stand-in `go`.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runPreMergeGate } from '../lib/premerge.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { commitAll, initRepo, makeFactory, REAL_FACTORY } from './helpers.mjs';

// quick-bad.txt: the quick check always fails. quick-flaky.txt: it fails only the first time it runs.
const MAKEFILE = `prescreen:
\t@echo prescreen >> $$TRACE
\t@if [ -e quick-bad.txt ]; then cat quick-bad.txt; exit 1; fi
\t@if [ -e quick-flaky.txt ] && [ ! -e $$TRACE.flaked ]; then touch $$TRACE.flaked; cat quick-flaky.txt; exit 1; fi
lint-web:
\t@echo lintweb >> $$TRACE
\t@if [ -e web-bad.txt ]; then cat web-bad.txt; exit 1; fi
fit:
\t@echo fitness >> $$TRACE
`;
// \`go list\` names one package, pkg/; \`go test\` fails when the tree has go-bad.txt.
const GO = `#!/bin/sh
if [ "$1" = list ]; then echo "example.com/m/pkg|$PWD/pkg|||"; exit 0; fi
echo gotest >> $TRACE
echo "$*" >> $TRACE.args
if [ "$2" = -list ]; then printf 'TestA\\nTestB\\nTestC\\nTestD\\nBenchmarkX\\nok  example.com/m/pkg 0.1s\\n'; exit 0; fi
# go-split.txt: the part that runs TestA fails it; the part that runs TestB crashes without naming a test.
if [ -e go-split.txt ]; then case "$*" in *TestA*) printf -- '--- FAIL: TestA (1s)\\nFAIL\\texample.com/m/pkg\\t1s\\n'; exit 1;; esac; fi
if [ -e go-crash.txt ]; then printf 'panic: test timed out after 45m0s\\nFAIL\\texample.com/m/pkg\\t2700s\\n'; exit 1; fi
# go-onmain.txt: TestOld fails on every tree that has it, with a different running time each run.
if [ -e go-onmain.txt ]; then n=$(wc -l < $TRACE.args); printf -- '--- FAIL: TestOld (%s.5s)\\n' "$n"; [ -e go-bad.txt ] || { printf 'FAIL\\texample.com/m/pkg\\t0.1s\\n'; exit 1; }; fi
if [ -e go-bad.txt ]; then printf -- '--- FAIL: TestReal (0.1s)\\nFAIL\\texample.com/m/pkg\\t0.1s\\n'; exit 1; fi
echo "ok  example.com/m/pkg 0.1s"
`;
const QUICK = 'internal/x/callers_test.go:5: files import tenantref without being permitted\n';

async function run({ onMain = {}, branch, retry = true, mode = [], env = {} }) {
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'lightbin-'));
  fs.writeFileSync(path.join(bin, 'go'), GO, { mode: 0o755 });
  const trace = path.join(bin, 'trace');
  const saved = { PATH: process.env.PATH, TRACE: process.env.TRACE, LIGHT_FITNESS: process.env.LIGHT_FITNESS, LIGHT_SPLIT: process.env.LIGHT_SPLIT, LIGHT_SPLIT_PARTS: process.env.LIGHT_SPLIT_PARTS };
  Object.assign(process.env, { PATH: `${bin}:${saved.PATH}`, TRACE: trace, LIGHT_FITNESS: 'fit', ...env });
  const argv = ['bash', path.join(REAL_FACTORY, 'bin', 'light-filter.sh'), ...mode];
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv, timeout_minutes: 5, retry_failed_jobs: retry }; } });
  try {
    initRepo(f.root);
    fs.writeFileSync(path.join(f.root, 'Makefile'), MAKEFILE);
    fs.mkdirSync(path.join(f.root, 'pkg'));
    fs.writeFileSync(path.join(f.root, 'pkg', 'a.go'), 'package pkg\n');
    for (const [n, t] of Object.entries(onMain)) fs.writeFileSync(path.join(f.root, n), t);
    commitAll(f.root, 'ci fixture');
    const wt = await ensureWorktree(f.ctx, 'T-9001');
    fs.writeFileSync(path.join(wt.path, 'pkg', 'b.go'), 'package pkg\n');
    for (const [n, t] of Object.entries(branch)) fs.writeFileSync(path.join(wt.path, n), t);
    commitAll(wt.path, 'work');
    const verdict = await runPreMergeGate(f.ctx, { id: 'T-9001', title: 'work' });
    const steps = fs.readFileSync(trace, 'utf8').split('\n').filter(Boolean);
    const args = fs.existsSync(`${trace}.args`) ? fs.readFileSync(`${trace}.args`, 'utf8').split('\n').filter(Boolean) : [];
    return { verdict, args, count: (s) => steps.filter((x) => x === s).length, text: fs.readFileSync(verdict.log, 'utf8') };
  } finally {
    for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v;
    f.cleanup();
    fs.rmSync(bin, { recursive: true, force: true });
  }
}

test('a new quick-check failure stops the filter before the Go tests, and the ticket is refused with that finding', async () => {
  const r = await run({ branch: { 'quick-bad.txt': QUICK, 'go-bad.txt': 'x\n' } });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
  assert.equal(r.count('gotest'), 0, 'no Go tests, in the first run or the re-check');
  assert.ok(r.verdict.findings.some((l) => /files import tenantref/.test(l)), r.verdict.findings.join('|'));
  assert.ok(r.verdict.findings.some((l) => l.startsWith('light-filter/early-stop: ')));
});

test('a quick-check failure main also has does not stop the filter: every check and the Go tests still run', async () => {
  const r = await run({ onMain: { 'quick-bad.txt': QUICK }, branch: {} });
  assert.equal(r.verdict.status, 'pass', r.verdict.summary);
  assert.ok(r.count('gotest') >= 1, 'the Go tests ran');
  assert.doesNotMatch(r.text, /early-stop/);
});

test('the same known failure plus a broken Go test is still refused', async () => {
  const r = await run({ onMain: { 'quick-bad.txt': QUICK }, branch: { 'go-bad.txt': 'x\n' } });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
  assert.ok(r.verdict.findings.includes('FAIL TestReal'), r.verdict.findings.join('|'));
});

test('a quick check that failed once by chance cannot hide a Go failure that only the re-check got far enough to see', async () => {
  const r = await run({ branch: { 'quick-flaky.txt': QUICK, 'go-bad.txt': 'x\n' } });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
  assert.ok(r.verdict.findings.includes('FAIL TestReal'), r.verdict.findings.join('|'));
  assert.ok(!r.verdict.findings.some((l) => /early-stop|tenantref/.test(l)), 'what did not happen again is not counted');
});

test('a quick check that failed once by chance, with everything else clean, passes after the full re-check', async () => {
  const r = await run({ branch: { 'quick-flaky.txt': QUICK } });
  assert.equal(r.verdict.status, 'pass', r.verdict.summary);
  assert.equal(r.count('gotest'), 1, 'the Go tests ran in the re-check');
});

test('with the re-check off, a stopped-early run is still a refusal, never a pass', async () => {
  const r = await run({ branch: { 'quick-flaky.txt': QUICK }, retry: false });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
});

const FORMAT = 'Checking formatting...\n[warn] src/app/shell.tsx\n[warn] Code style issues found in the above file. Run Prettier with --write to fix.\n';

test('the website checks run, and a new formatting error refuses the ticket, naming the file, before any Go test', async () => {
  const r = await run({ branch: { 'web-bad.txt': FORMAT } });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
  assert.ok(r.verdict.findings.includes('web/src/app/shell.tsx: prettier: not formatted'), r.verdict.findings.join('|'));
  assert.equal(r.count('gotest'), 0);
});

test('a website error main also has does not refuse a clean ticket', async () => {
  const r = await run({ onMain: { 'web-bad.txt': FORMAT }, branch: {} });
  assert.equal(r.verdict.status, 'pass', r.verdict.summary);
  assert.ok(r.count('gotest') >= 1);
});

test('group mode runs the quick and fitness checks, never the Go tests', async () => {
  const r = await run({ mode: ['group'], branch: { 'go-bad.txt': 'x\n' } });
  assert.equal(r.verdict.status, 'pass', r.verdict.summary);
  assert.equal(r.count('gotest'), 0);
  assert.ok(r.count('lintweb') >= 1 && r.count('fitness') >= 1);
});

test('group mode does not stop early: the fitness checks still run, so every failing ticket can be named at once', async () => {
  const r = await run({ mode: ['group'], branch: { 'web-bad.txt': FORMAT, 'quick-bad.txt': QUICK } });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
  assert.ok(r.count('fitness') >= 1);
  assert.doesNotMatch(r.text, /early-stop/);
  assert.equal(r.verdict.findings.filter((l) => /prettier|tenantref/.test(l)).length, 2, r.verdict.findings.join('|'));
});

test('a Go test that fails on main too is not new, even though its running time differs, and only that test is re-run there', async () => {
  const r = await run({ onMain: { 'go-onmain.txt': 'x\n' }, branch: {}, retry: false });
  assert.match(r.text, /Go test failures all exist on main too/);
  assert.equal(r.verdict.status, 'pass', r.verdict.summary);
  assert.ok(r.args.some((a) => a.includes('-run ^(TestOld)$ example.com/m/pkg')), r.args.join('\n'));
});

test('a new Go failure beside an old one is still refused, naming only the new test', async () => {
  const r = await run({ onMain: { 'go-onmain.txt': 'x\n' }, branch: { 'go-bad.txt': 'x\n' }, retry: false });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
  assert.match(r.text, /^--- FAIL: TestReal$/m);
});

const testRuns = (r) => r.args.filter((a) => a.startsWith('test ') && !a.startsWith('test -list'));

test('a slow package runs in parts that together hold every listed test exactly once', async () => {
  const r = await run({ branch: {}, retry: false, env: { LIGHT_SPLIT: 'm/pkg', LIGHT_SPLIT_PARTS: '3' } });
  assert.equal(r.verdict.status, 'pass', r.verdict.summary);
  const names = testRuns(r).flatMap((a) => /-run \^\(([\w|]+)\)\$ example\.com\/m\/pkg$/.exec(a)[1].split('|'));
  assert.equal(testRuns(r).length, 3);
  assert.deepEqual(names.sort(), ['TestA', 'TestB', 'TestC', 'TestD']);
});

test('a failure in one part refuses the ticket', async () => {
  const r = await run({ branch: { 'go-split.txt': 'x\n' }, retry: false, env: { LIGHT_SPLIT: 'm/pkg' } });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
  assert.match(r.text, /^--- FAIL: TestA$/m);
});

test('a package that crashes or times out without naming a test no longer passes the filter', async () => {
  const r = await run({ branch: { 'go-crash.txt': 'x\n' }, retry: false });
  assert.equal(r.verdict.status, 'blocked', r.verdict.summary);
  assert.match(r.text, /^FAIL example\.com\/m\/pkg$/m);
});

test('the same crash on main is not counted against the ticket', async () => {
  const r = await run({ onMain: { 'go-crash.txt': 'x\n' }, branch: {}, retry: false });
  assert.equal(r.verdict.status, 'pass', r.verdict.summary);
});

test('the default list holds the short full-run checks, and every fitness target in it is part of make fitness', () => {
  const script = fs.readFileSync(path.join(REAL_FACTORY, 'bin', 'light-filter.sh'), 'utf8');
  const list = /^LIGHT_FITNESS="\$\{LIGHT_FITNESS:-([^}]+)\}"$/m.exec(script)?.[1].split(' ') ?? [];
  for (const t of ['fitness-agent-host', 'fitness-group-member', 'fitness-platform-scope', 'fitness-connector-repl', 'fitness-oracles', 'fitness-packaging', 'fitness-stack']) {
    assert.ok(list.includes(t), `${t} is not in the quick check`);
  }
  const mk = fs.readFileSync(path.join(REAL_FACTORY, '..', 'tools', 'ci', 'ci.mk'), 'utf8');
  const full = /^fitness:([^#\n]*)/m.exec(mk)[1].trim().split(/\s+/);
  assert.deepEqual(list.filter((t) => t.startsWith('fitness-') && !full.includes(t)), []);
});
