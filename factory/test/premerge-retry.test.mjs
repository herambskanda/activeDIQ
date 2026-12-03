// Merge plan 5.1 and 5.2: the gate re-runs the failed jobs once before refusing (a finding counts only if it reproduces),
// and a saved baseline of main is only reused on the UTC day it was made.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { runPreMergeGate, preMergeSettings, failedGoTests, goTestRetryArgv, parseMakeDatabase, skippedJobs, extractFindings } from '../lib/premerge.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { commitAll, initRepo, makeFactory } from './helpers.mjs';

// check.mjs prints the lines of violations.txt, and the lines of flaky.txt only the FIRST time it runs in a tree
// (a marker file records that it ran), the way a timing- or cache-sensitive test fails once and passes again.
const CHECK = `import fs from 'node:fs';
const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split('\\n').filter(Boolean) : []);
let bad = 0;
for (const l of read('violations.txt')) { const [file, line, msg] = l.split('|'); console.error(\`\${file}:\${line}: P1 (ADR-0002 fitness function): \${msg}\`); bad++; }
if (fs.existsSync('flaky.txt') && !fs.existsSync('flaky-ran.marker')) {
  fs.writeFileSync('flaky-ran.marker', '1');
  for (const l of read('flaky.txt')) { const [file, line, msg] = l.split('|'); console.error(\`\${file}:\${line}: P1 (ADR-0002 fitness function): \${msg}\`); bad++; }
}
process.exit(bad ? 1 : 0);
`;
const OLD = 'internal/a/x.go|10|identifier "OnPremisesSID" names a deployment profile';
const NEW = 'internal/c/z.go|5|identifier "CloudThing" names a deployment profile';

function setup({ retry, daily = false, argv = ['node', 'check.mjs'], main = [], makefile = null } = {}) {
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv, timeout_minutes: 5, retry_failed_jobs: retry, baseline_daily_refresh: daily }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'check.mjs'), CHECK);
  fs.writeFileSync(path.join(f.root, 'violations.txt'), main.length ? `${main.join('\n')}\n` : '');
  if (makefile) fs.writeFileSync(path.join(f.root, 'Makefile'), makefile);
  commitAll(f.root, 'ci fixture');
  return f;
}
async function branchWith(f, id, files) {
  const wt = await ensureWorktree(f.ctx, id);
  for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(wt.path, file), text);
  fs.writeFileSync(path.join(wt.path, `work-${id}.txt`), 'work\n');
  commitAll(wt.path, `work ${id}`);
  return { id, title: `work ${id}` };
}

test('a finding that fails once and passes on the re-run does not refuse the ticket (main green)', async () => {
  const f = setup({ retry: true });
  try {
    const t = await branchWith(f, 'T-9001', { 'flaky.txt': `${NEW}\n` });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'pass', v.summary);
    assert.match(v.summary, /re-ran .* once: 1 finding\(s\) did not reproduce/);
    assert.equal(v.retry.dropped.length, 1);
  } finally { f.cleanup(); }
});

test('the same flaky finding refuses the ticket when the retry is off', async () => {
  const f = setup({ retry: false });
  try {
    const t = await branchWith(f, 'T-9001', { 'flaky.txt': `${NEW}\n` });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'blocked');
    assert.equal(v.retry, undefined);
  } finally { f.cleanup(); }
});

test('a finding that reproduces on the re-run still refuses the ticket, and says it was confirmed', async () => {
  const f = setup({ retry: true });
  try {
    const t = await branchWith(f, 'T-9001', { 'violations.txt': `${NEW}\n` });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'blocked');
    assert.match(v.summary, /the findings reproduced/);
    assert.equal(v.findings.length, 1);
  } finally { f.cleanup(); }
});

test('with main red for an old finding, a flaky new finding is dropped and the old one still counts as known', async () => {
  const f = setup({ retry: true, main: [OLD] });
  try {
    const t = await branchWith(f, 'T-9001', { 'flaky.txt': `${NEW}\n` });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'pass', v.summary);
    assert.match(v.summary, /is red \(1 known findings\); after re-running the failed jobs once/);
  } finally { f.cleanup(); }
});

test('with make, only the failed target is re-run', async () => {
  // the target fails once, and only in a candidate tree (main's own baseline run is clean)
  const makefile = 'ci: stable flaky\nstable:\n\t@true\nflaky:\n\t@case "$$PWD" in *cand-*) if [ ! -e flaky-ran.marker ]; then touch flaky-ran.marker; exit 1; fi;; esac\n';
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile });
  try {
    const t = await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'pass', v.summary);
    assert.deepEqual(v.retry.argv, ['make', '-k', 'flaky']);
  } finally { f.cleanup(); }
});

const GO_LOG = [
  'ok  \tgithub.com/x/good\t1.2s',
  '--- FAIL: TestAlpha (0.10s)',
  '    --- FAIL: TestAlpha/sub (0.00s)',
  '--- FAIL: TestBeta (0.20s)',
  'FAIL',
  'FAIL\tgithub.com/x/one\t3.4s',
  '?   \tgithub.com/x/none\t[no test files]',
  'panic: boom',
  'FAIL\tgithub.com/x/two\t0.5s',
  'FAIL\tgithub.com/x/three [build failed]',
].join('\n');

test('failedGoTests pairs each failed test with its own package', () => {
  const m = failedGoTests(GO_LOG);
  assert.deepEqual([...m.keys()], ['github.com/x/one', 'github.com/x/two', 'github.com/x/three']);
  assert.deepEqual([...m.get('github.com/x/one')].sort(), ['TestAlpha', 'TestBeta']);
  assert.equal(m.get('github.com/x/two').size, 0);
  assert.equal(failedGoTests('ok  \tgithub.com/x/good\t1s\n').size, 0);
});

test('goTestRetryArgv names the failed tests, re-runs a package with no named failure whole, and refuses odd names', () => {
  const one = 'x\n--- FAIL: TestB (0s)\n--- FAIL: TestA/s (0s)\nFAIL\tgithub.com/x/p\t1s\n';
  assert.deepEqual(goTestRetryArgv(one), ['go', 'test', '-count=1', '-p', '3', '-timeout', '45m', '-run', '^(TestA|TestB)$', 'github.com/x/p']);
  assert.deepEqual(goTestRetryArgv(GO_LOG), ['go', 'test', '-count=1', '-p', '3', '-timeout', '45m', 'github.com/x/one', 'github.com/x/three', 'github.com/x/two']);
  assert.equal(goTestRetryArgv('no go output here'), null);
  assert.equal(goTestRetryArgv('--- FAIL: Test$(rm) (0s)\nFAIL\tgithub.com/x/p\t1s\n'), null);
  assert.equal(goTestRetryArgv('--- FAIL: TestA (0s)\nFAIL\tgithub.com/x/p;rm\t1s\n'), null);
});

test('a failed test-go is re-run as just the failed tests, and a pass on the re-run clears the ticket', async () => {
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'fakego-'));
  const argsFile = path.join(bin, 'args.txt');
  fs.writeFileSync(path.join(bin, 'go'), `#!/bin/sh\necho "$@" > ${argsFile}\nexit 0\n`, { mode: 0o755 });
  const makefile = 'ci: test-go\ntest-go:\n\t@case "$$PWD" in *cand-*) printf -- "--- FAIL: TestFlaky (0.1s)\\nFAIL\\nFAIL\\tgithub.com/x/pkg\\t0.2s\\n"; exit 1;; esac\n';
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile });
  const oldPath = process.env.PATH;
  process.env.PATH = `${bin}:${oldPath}`;
  try {
    const t = await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'pass', v.summary);
    assert.deepEqual(v.retry.argv, ['go', 'test', '-count=1', '-p', '3', '-timeout', '45m', '-run', '^(TestFlaky)$', 'github.com/x/pkg']);
    assert.equal(fs.readFileSync(argsFile, 'utf8').trim(), 'test -count=1 -p 3 -timeout 45m -run ^(TestFlaky)$ github.com/x/pkg');
  } finally { process.env.PATH = oldPath; f.cleanup(); fs.rmSync(bin, { recursive: true, force: true }); }
});

test('a Go test that fails again on the scoped re-run still refuses the ticket', async () => {
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'fakego-'));
  fs.writeFileSync(path.join(bin, 'go'), '#!/bin/sh\nprintf -- "--- FAIL: TestFlaky (0.1s)\\nFAIL\\nFAIL\\tgithub.com/x/pkg\\t0.2s\\n"\nexit 1\n', { mode: 0o755 });
  const makefile = 'ci: test-go\ntest-go:\n\t@case "$$PWD" in *cand-*) printf -- "--- FAIL: TestFlaky (0.1s)\\nFAIL\\nFAIL\\tgithub.com/x/pkg\\t0.2s\\n"; exit 1;; esac\n';
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile });
  const oldPath = process.env.PATH;
  process.env.PATH = `${bin}:${oldPath}`;
  try {
    const t = await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(v.findings.some((l) => l.includes('FAIL github.com/x/pkg TestFlaky')), v.findings.join('|'));
    assert.ok(v.findings.some((l) => l.includes('FAILED test-go')), v.findings.join('|'));
  } finally { process.env.PATH = oldPath; f.cleanup(); fs.rmSync(bin, { recursive: true, force: true }); }
});

test('a saved baseline is reused on the day it was made and run again the next UTC day (daily refresh)', async () => {
  for (const daily of [false, true]) {
    const f = setup({ retry: false, daily, main: [OLD] });
    try {
      const t1 = await branchWith(f, 'T-9001', { 'violations.txt': `${OLD}\n` });
      await runPreMergeGate(f.ctx, t1); // red main with no new finding: ratchet pass, baseline cached
      const dir = path.join(f.ctx.stateDir, 'premerge');
      const files = fs.readdirSync(dir).filter((n) => /^baseline-.*\.json$/.test(n));
      assert.ok(files.length >= 1, 'a baseline was saved');
      const yesterday = new Date(Date.now() - 36 * 3600 * 1000);
      for (const n of files) fs.utimesSync(path.join(dir, n), yesterday, yesterday);
      const t2 = await branchWith(f, 'T-9002', { 'violations.txt': `${OLD}\n${NEW}\n` });
      const v = await runPreMergeGate(f.ctx, t2);
      assert.equal(v.status, 'blocked');
      assert.match(v.summary, daily ? /ran a fresh baseline/ : /reused the cached run/);
    } finally { f.cleanup(); }
  }
});

test('the new settings are validated', () => {
  const cfg = (pm) => ({ dispatcher: { pre_merge: { enabled: true, argv: ['x'], ...pm } } });
  assert.throws(() => preMergeSettings(cfg({ retry_failed_jobs: 'yes' })), /retry_failed_jobs must be true or false/);
  assert.throws(() => preMergeSettings(cfg({ baseline_daily_refresh: 1 })), /baseline_daily_refresh must be true or false/);
  assert.equal(preMergeSettings(cfg({})).retry_failed_jobs, false);
  assert.equal(preMergeSettings(cfg({})).baseline_daily_refresh, false);
});

test('a package run in parts adds up its failed tests, and one nameless failure means the whole package', () => {
  const part = (t) => `${t ? `--- FAIL: ${t} (1s)\n` : 'panic: boom\n'}FAIL\tgithub.com/x/p\t1s\n`;
  assert.deepEqual([...failedGoTests(part('TestA') + part('TestB')).get('github.com/x/p')], ['TestA', 'TestB']);
  for (const log of [part('TestA') + part(null), part(null) + part('TestA')]) assert.equal(failedGoTests(log).get('github.com/x/p').size, 0);
});

// 2026-11-30: ways a red run could pass although not every job had run. Each Makefile fails only in a candidate tree.
const ONCE = (name) => `@case "$$PWD" in *cand-*) if [ ! -e ${name}.marker ]; then touch ${name}.marker; exit 1; fi;; esac`;
const CAND = (cmd) => `@case "$$PWD" in *cand-*) ${cmd};; esac`;
async function gate(makefile, { files = { 'noop.txt': 'x\n' }, fakeGo = null, fakeMake = null, argv = ['make', '-k', 'ci'] } = {}) {
  const f = setup({ retry: true, argv, makefile });
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'fakego-'));
  fs.writeFileSync(path.join(bin, 'go'), fakeGo ?? '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  if (fakeMake) fs.writeFileSync(path.join(bin, 'make'), fakeMake(execFileSync('which', ['make'], { encoding: 'utf8' }).trim()), { mode: 0o755 });
  const oldPath = process.env.PATH;
  process.env.PATH = `${bin}:${oldPath}`;
  try {
    return await runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', files));
  } finally { process.env.PATH = oldPath; f.cleanup(); fs.rmSync(bin, { recursive: true, force: true }); }
}
const NO_PASS = /the gate cannot pass the merge result/;

test('jobs a failed setup job held back are run on their own: green passes, a failure of theirs refuses', async () => {
  for (const top of ['ci: tests', 'ci: group\n\t@echo "make ci: passed"\ngroup: tests\n\t@echo "make group: passed"']) {
    const rest = `install:\n\t${ONCE('install')}\ntests: install\n\t@test ! -e bug\n`;
    const v = await gate(`${top}\n${rest}`);
    assert.equal(v.status, 'pass', v.summary);
    assert.match(v.summary, /ran the 1 job\(s\) the failed ones had held back once on their own \(tests\): passed/);
    const bad = await gate(`${top}\n${rest}`, { files: { bug: 'x\n' } });
    assert.equal(bad.status, 'blocked', bad.summary);
    assert.deepEqual(bad.findings, ['FAILED tests']);
    assert.match(bad.log, /-skipped\.log$/);
  }
});

test('a skipped test-go runs itself; the Go tests another job failed do not stand in for it', async () => {
  const mk = (testGo) => `ci: modules test-go\nmodules:\n\t@case "$$PWD" in *cand-*) if [ ! -e m.marker ]; then touch m.marker; printf -- '--- FAIL: Test_M14 (0s)\\nFAIL\\texample.com/p\\t1s\\n'; exit 1; fi;; esac\ninstall:\n\t${ONCE('install')}\ntest-go: install\n\t${testGo}\n`;
  const ran = await gate(mk('@true'));
  assert.equal(ran.status, 'pass', ran.summary);
  assert.match(ran.summary, /held back once on their own \(test-go\): passed/);
  const red = await gate(mk(CAND('echo "--- FAIL: TestReal (0s)"; printf "FAIL\\texample.com/q\\t1s\\n"; exit 1')), { fakeGo: '#!/bin/sh\nexit 1\n' });
  assert.equal(red.status, 'blocked', red.summary);
  assert.ok(red.findings.includes('FAILED test-go'), red.findings.join('|'));
});

test('a setup job red on main and on the merge result gives no verdict', async () => {
  await assert.rejects(gate('ci: tests\ninstall:\n\t@false\ntests: install\n\t@test ! -e bug\n', { files: { bug: 'x\n' } }), NO_PASS);
});

test('a setup job that fails again when the held-back jobs run gives no verdict, and saves nothing', async () => {
  // fails on the 1st and 3rd run in the candidate tree (the full run and the held-back run), passes on the re-run
  const flip = '@case "$$PWD" in *cand-*) n=$$(cat n.count 2>/dev/null || echo 0); echo $$((n+1)) > n.count; if [ $$n = 0 ] || [ $$n = 2 ]; then exit 1; fi;; esac';
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile: `ci: tests\ninstall:\n\t${flip}\ntests: install\n\t@true\n` });
  try {
    await assert.rejects(runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' })), /install failed again, so tests may never have run/);
    assert.deepEqual(fs.readdirSync(path.join(f.ctx.stateDir, 'premerge')).filter((n) => n.startsWith('baseline-tree-')), []);
  } finally { f.cleanup(); }
});

test('main red in jobs nothing depends on does not make every train fail', async () => {
  // fitness-profiles and ci-proof fail on main (2026-12-01); no job waits for them
  const makefile = 'ci: fitness-profiles ci-proof test-go\nfitness-profiles:\n\t@echo "internal/a/x.go:1: P1 (ADR-0002 fitness function): old"; exit 1\nci-proof:\n\t@echo "ci-proof: stale"; exit 1\ntest-go:\n\t@true\n';
  const v = await gate(makefile);
  assert.equal(v.status, 'pass', v.summary);
  assert.doesNotMatch(v.summary, /held back/);
});

test('a finding in the held-back jobs that main has too passes; a new one refuses', async () => {
  const known = 'internal/a/x.go:1: P1 (ADR-0002 fitness function): old';
  const mk = (line, guard) => `ci: fitness tests\ninstall:\n\t${ONCE('install')}\nfitness:\n\t@echo "${known}"; exit 1\ntests: install\n\t${guard(`echo "${line}"; exit 1`)}\n`;
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile: mk(known, (c) => `@${c}`) });
  try {
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' }));
    assert.equal(v.status, 'pass', v.summary);
    assert.match(v.summary, /only findings main has/);
    land(f, 'T-9001');
    const [saved] = savedFor(f);
    const count = (re) => saved.findings.filter(([k]) => re.test(k)).reduce((n, [, c]) => n + c, 0);
    assert.equal(count(/P1 .*old/), 2, 'the saved result has what main has: both copies of the finding');
    assert.equal(count(/FAILED tests/), 1, 'and the job that was held back');
  } finally { f.cleanup(); }
  const g = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile: mk('internal/c/z.go:5: P1 (ADR-0002 fitness function): fresh', CAND) });
  try {
    const v = await runPreMergeGate(g.ctx, await branchWith(g, 'T-9001', { 'noop.txt': 'x\n' }));
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(v.findings.some((l) => /fresh/.test(l)), v.findings.join('|'));
  } finally { g.cleanup(); }
});

test('a held-back job that fails once and passes on the re-run does not refuse', async () => {
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile: `ci: tests\ninstall:\n\t${ONCE('install')}\ntests: install\n\t@case "$$PWD" in *cand-*) if [ ! -e t.marker ]; then touch t.marker; echo "internal/c/z.go:5: P1 (ADR-0002 fitness function): flaky"; exit 1; fi;; esac\n` });
  try {
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' }));
    assert.equal(v.status, 'pass', v.summary);
  } finally { f.cleanup(); }
});

test("a cut-off or empty make database gives no verdict: missing entries would hide the jobs behind a failure", async () => {
  const makefile = `ci: tests\ninstall:\n\t${ONCE('install')}\ntests: install\n\t@true\n`;
  const cut = (real) => `#!/bin/sh\ncase "$*" in *-pRrq*) ${real} "$@" | sed '/^# files hash-table stats/,$d';; *) exec ${real} "$@";; esac\n`;
  const empty = (real) => `#!/bin/sh\ncase "$*" in *-pRrq*) exit 0;; *) exec ${real} "$@";; esac\n`;
  for (const fakeMake of [cut, empty]) await assert.rejects(gate(makefile, { fakeMake }), /make's database cannot be read/);
  assert.equal((await gate(makefile)).status, 'pass', 'the same Makefile passes with a whole database');
});

test('a gate command with no named goal gives no verdict when a failed job may have held jobs back', async () => {
  await assert.rejects(gate(`ci: tests\ninstall:\n\t${ONCE('install')}\ntests: install\n\t@true\n`, { argv: ['make', '-k'] }), /make's database cannot be read/);
});

test('findings of held-back jobs seen once, after an early stop, are not saved as the next baseline', async () => {
  const early = '@case "$$PWD" in *cand-*) if [ ! -e e.marker ]; then touch e.marker; echo "light-filter/early-stop: the quick checks fail in a way main does not; the other checks were not run"; echo "internal/c/z.go:5: P1 (ADR-0002 fitness function): flaky"; exit 1; fi;; esac';
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile: `ci: tests\ninstall:\n\t${ONCE('install')}\ntests: install\n\t${early}\n` });
  try {
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' }));
    assert.equal(v.status, 'pass', v.summary);
    land(f, 'T-9001');
    assert.deepEqual(savedFor(f), []);
  } finally { f.cleanup(); }
});

test('exit 2 with no failed job that can be read from the log gives no verdict', async () => {
  const makefile = 'ci: known tests\nknown:\n\t@echo "internal/a/x.go:1: P1 (ADR-0002 fitness function): old"; exit 1\ntests:\n\t@true\n';
  // another locale: make's error line is not the one the gate reads
  const foreign = (real) => `#!/bin/sh\ncase "$*" in *-pRrq*) exec ${real} "$@";; esac\nout=$(${real} "$@" 2>&1); rc=$?\nprintf '%s\\n' "$out" | sed 's/\\*\\*\\* \\[/XXX [/'\nexit $rc\n`;
  await assert.rejects(gate(makefile, { fakeMake: foreign }), /no failed job could be read from its log/);
  assert.equal((await gate(makefile)).status, 'pass', 'the same run passes when its failures can be read');
});

test('a result that cannot be dated is not saved, and the verdict stands', async () => {
  const f = setup({ retry: true });
  const real = fs.utimesSync;
  fs.utimesSync = (file, ...rest) => { if (/baseline-tree-/.test(String(file))) throw new Error('EPERM'); return real(file, ...rest); };
  try {
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' }));
    assert.equal(v.status, 'pass', v.summary);
    land(f, 'T-9001');
    assert.deepEqual(fs.readdirSync(path.join(f.ctx.stateDir, 'premerge')).filter((n) => n.startsWith('baseline-tree-') && n.endsWith('.json')), []);
  } finally { fs.utimesSync = real; f.cleanup(); }
});

test('a killed run of the held-back jobs gives no verdict', async () => {
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile: `ci: tests\ninstall:\n\t${ONCE('install')}\ntests: install\n\t${CAND('kill -9 $$PPID')}\n` });
  try {
    await assert.rejects(runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' })), /running the 1 job\(s\) behind it: make did not finish its run/);
  } finally { f.cleanup(); }
});

test('a prerequisite that fails only on the re-run does not erase the failure behind it', async () => {
  const v = await gate(`ci: lint\ninstall:\n\t${CAND('if [ -e i.marker ]; then exit 1; fi; touch i.marker')}\nlint: install\n\t${CAND('exit 1')}\n`);
  assert.equal(v.status, 'blocked', v.summary);
  assert.ok(v.findings.includes('FAILED lint'), v.findings.join('|'));
});

test("test-go dying with no FAIL line is not narrowed to another job's Go failure", async () => {
  const v = await gate(`ci: other test-go\nother:\n\t@case "$$PWD" in *cand-*) if [ ! -e o.marker ]; then touch o.marker; printf 'FAIL\\texample.com/p\\t1s\\n'; exit 1; fi;; esac\ntest-go: other-done\n\t${CAND('exit 1')}\nother-done:\n\t@true\n`);
  assert.equal(v.status, 'blocked', v.summary);
  assert.ok(v.findings.includes('FAILED test-go'), v.findings.join('|'));
});

test('a missing prerequisite and a killed make each stop a pass', async () => {
  const known = 'ci: known tests\nknown:\n\t@echo "internal/a/x.go:1: P1 (ADR-0002 fitness function): old"; exit 1\n';
  const cases = {
    missing: [/no rule for a target/, `${known}tests: renamed.txt\n\t@true\n`],
    killed: [/killed by a signal.*no verdict/, `ci: known tests\nknown:\n\t@echo "internal/a/x.go:1: P1 (ADR-0002 fitness function): old"; exit 1\ntests: known-ok\n\t${CAND('kill -9 $$PPID')}\nknown-ok:\n\t@true\n`],
  };
  for (const [name, [why, makefile]] of Object.entries(cases)) {
    // main is red the same way, so without the check nothing here is new
    const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile: makefile.replaceAll('*cand-*', '*') });
    try {
      await assert.rejects(runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' })), why, name);
    } finally { f.cleanup(); }
  }
});

test('in this repository, the jobs behind the shared setup jobs are found', () => {
  const root = fileURLToPath(new URL('../..', import.meta.url));
  const { stdout } = spawnSync('make', ['-pRrq', ':'], { cwd: root, encoding: 'utf8', env: { ...process.env, LC_ALL: 'C' }, maxBuffer: 1 << 26 });
  const db = parseMakeDatabase(stdout);
  const behind = skippedJobs(db, ['web-install'], ['ci']);
  for (const job of ['test-go', 'test-web', 'lint-web', 'build-web', 'ci-proof', 'fitness-api']) assert.ok(behind.includes(job), `${job}: ${behind.join(' ')}`);
  for (const not of ['gen-api', 'ci', 'ci-fast', 'ci-full']) assert.ok(!behind.includes(not), not);
  assert.ok(skippedJobs(db, ['fitness-corpus'], ['ci']).includes('fitness-oracles'));
  assert.deepEqual(skippedJobs(db, ['fitness-stack'], ['ci']), []);
});

// Lands the branch the way the dispatcher does, so main's tree is the tree that was just gated.
const land = (f, id) => execFileSync('git', ['merge', '--no-ff', '-m', `land ${id}`, `factory/${id}`], { cwd: f.root, stdio: 'ignore' });
const savedFor = (f) => {
  const tree = execFileSync('git', ['rev-parse', 'HEAD^{tree}'], { cwd: f.root, encoding: 'utf8' }).trim();
  const dir = path.join(f.ctx.stateDir, 'premerge');
  const names = fs.readdirSync(dir).filter((n) => n.startsWith(`baseline-tree-${tree.slice(0, 12)}-`));
  return names.map((n) => JSON.parse(fs.readFileSync(path.join(dir, n), 'utf8')));
};

test('after a pass cleared by the re-run, the next gate reuses that result and the cleared finding is not excused (main green)', async () => {
  const f = setup({ retry: true });
  try {
    const t1 = await branchWith(f, 'T-9001', { 'flaky.txt': `${NEW}\n` });
    assert.equal((await runPreMergeGate(f.ctx, t1)).status, 'pass');
    land(f, 'T-9001');
    const [saved, ...rest] = savedFor(f);
    assert.ok(saved && !rest.length, 'one saved result for the landed tree');
    assert.deepEqual([saved.code, saved.findings], [0, []]);
    const t2 = await branchWith(f, 'T-9002', { 'violations.txt': `${NEW}\n` });
    const v = await runPreMergeGate(f.ctx, t2);
    assert.equal(v.status, 'blocked', v.summary);
    assert.match(v.summary, /reused the cached run on the same tree/);
    assert.ok(v.findings.some((l) => /CloudThing/.test(l)), v.findings.join('|'));
  } finally { f.cleanup(); }
});

test('the saved result keeps main\'s old finding and leaves the cleared one out, with no second run on main', async () => {
  const f = setup({ retry: true, main: [OLD] });
  try {
    const t1 = await branchWith(f, 'T-9001', { 'flaky.txt': `${NEW}\n` });
    assert.equal((await runPreMergeGate(f.ctx, t1)).status, 'pass');
    land(f, 'T-9001');
    const [saved] = savedFor(f);
    assert.ok(saved, 'a result was saved for the landed tree');
    assert.equal(saved.findings.length, 1);
    assert.match(saved.findings[0][0], /OnPremisesSID/);
    assert.ok(!JSON.stringify(saved.findings).includes('CloudThing'));
    const t2 = await branchWith(f, 'T-9002', { 'violations.txt': `${OLD}\n${NEW}\n` });
    const v = await runPreMergeGate(f.ctx, t2);
    assert.equal(v.status, 'blocked', v.summary);
    assert.match(v.summary, /reused the cached run on the same tree/);
    assert.equal(v.findings.length, 1);
    assert.match(v.findings[0], /CloudThing/);
  } finally { f.cleanup(); }
});

test('a re-run that is red with no readable finding saves no result', async () => {
  // the target prints a finding the first time; the second time it fails while printing nothing, outside make's own lines
  const argv = ['node', 'twice.mjs'];
  const f = setup({ retry: true, argv });
  try {
    fs.writeFileSync(path.join(f.root, 'twice.mjs'), `import fs from 'node:fs';
if (!process.cwd().includes('cand-')) process.exit(0);
if (fs.existsSync('ran.marker')) process.exit(1);
fs.writeFileSync('ran.marker', '1');
console.error('internal/c/z.go:5: P1 (ADR-0002 fitness function): identifier "CloudThing" names a deployment profile');
process.exit(1);
`);
    commitAll(f.root, 'twice');
    const t = await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'pass', v.summary);
    land(f, 'T-9001');
    assert.deepEqual(savedFor(f), [], 'an unreadable red re-run must not be saved as a green main');
  } finally { f.cleanup(); }
});

test('after an early stop, findings were seen in one run only, so no result is saved', async () => {
  const f = setup({ retry: true, argv: ['node', 'early.mjs'] });
  try {
    fs.writeFileSync(path.join(f.root, 'early.mjs'), `import fs from 'node:fs';
if (!process.cwd().includes('cand-') || fs.existsSync('ran.marker')) process.exit(0);
fs.writeFileSync('ran.marker', '1');
console.error('light-filter/early-stop: the quick checks fail in a way main does not; the other checks and the Go tests were not run');
console.error('internal/c/z.go:5: P1 (ADR-0002 fitness function): identifier "CloudThing" names a deployment profile');
process.exit(1);
`);
    commitAll(f.root, 'early');
    const t = await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'pass', v.summary);
    land(f, 'T-9001');
    assert.deepEqual(savedFor(f), []);
  } finally { f.cleanup(); }
});

// The two rules together: what is saved is the finished run; a run that could not be finished saves nothing (see the
// "fails again" test above).
test('a cleared make run, with its held-back jobs run, is saved without the cleared finding', async () => {
  const once = '@case "$$PWD" in *cand-*) if [ ! -e f.marker ]; then touch f.marker; echo "internal/c/z.go:5: P1 (ADR-0002 fitness function): flaky"; exit 1; fi;; esac';
  for (const makefile of [`ci: lint tests\nlint:\n\t${once}\ntests:\n\t@true\n`, `ci: tests\ninstall:\n\t${once}\ntests: install\n\t@true\n`]) {
    const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile });
    try {
      const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' }));
      assert.equal(v.status, 'pass', v.summary);
      assert.ok(v.retry.dropped.length, 'the pass was cleared by the re-run');
      land(f, 'T-9001');
      const [saved, ...rest] = savedFor(f);
      assert.ok(saved && !rest.length);
      assert.deepEqual([saved.code, saved.findings], [0, []]);
    } finally { f.cleanup(); }
  }
});

test("make's error line glued to other output still counts as that target failing", () => {
  const keys = [...extractFindings('gimake: *** [tools/ci/ci.mk:58: lint-go] Error 1\npartialmake: *** [setup] Error 1\n').keys()];
  assert.ok(keys.includes('FAILED lint-go') && keys.includes('FAILED setup'), keys.join('|'));
  assert.equal(extractFindings('make: *** [tools/ci/ci.mk:58: lint-go] Error 1\n').get('FAILED lint-go'), 1, 'an ordinary line counts once');
});

test('a job that fails only on the branch with a glued error line is refused although main is red', async () => {
  const f = setup({ retry: true, argv: ['make', '-k', 'ci'], makefile: 'ci: known quiet\nknown:\n\t@echo "internal/a/x.go:1: P1 (ADR-0002 fitness function): old"; exit 1\nquiet:\n\t@if [ -e bug ]; then printf partial; exit 1; fi\n' });
  try {
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { bug: 'x\n' }));
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(v.findings.some((l) => /FAILED quiet/.test(l)), v.findings.join('|'));
  } finally { f.cleanup(); }
});

test('a failed Go package outside the last part of the test-go output is not left out of the re-run', async () => {
  // test-go prints a package failure, then text that looks like another make error, then a second one
  const fakeGo = '#!/bin/sh\necho "$@" >> "$GOLOG"\nexit 0\n';
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'golog-')), 'go.txt');
  process.env.GOLOG = log;
  try {
    const v = await gate(`ci: test-go\ntest-go:\n\t@case "$$PWD" in *cand-*) if [ ! -e t.marker ]; then touch t.marker; printf 'FAIL\\texample.com/hidden\\t1s\\nmake: *** [fake] Error 1\\nFAIL\\texample.com/seen\\t1s\\n'; exit 1; else exit 1; fi;; esac\n`, { fakeGo });
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(!fs.existsSync(log), 'not narrowed to one package: the whole target was re-run');
  } finally { delete process.env.GOLOG; fs.rmSync(path.dirname(log), { recursive: true, force: true }); }
});

test('a saved result is dated when its run started', async () => {
  const f = setup({ retry: true, daily: true });
  try {
    fs.writeFileSync(path.join(f.root, 'check.mjs'), 'await new Promise((r) => setTimeout(r, 2500));\n');
    commitAll(f.root, 'slow green check');
    const before = Date.now();
    assert.equal((await runPreMergeGate(f.ctx, await branchWith(f, 'T-9001', { 'noop.txt': 'x\n' }))).status, 'pass');
    const done = Date.now();
    const dir = path.join(f.ctx.stateDir, 'premerge');
    const [name] = fs.readdirSync(dir).filter((n) => n.startsWith('baseline-tree-'));
    const at = fs.statSync(path.join(dir, name)).mtimeMs;
    assert.ok(at >= before - 1000 && at <= done - 2000, `dated ${at - before} ms after the start of a ${done - before} ms gate`);
  } finally { f.cleanup(); }
});

test("a fresh baseline run on main is dated when it started too", async () => {
  const f = setup({ retry: false, daily: true });
  try {
    // the check is slow only on main (no cand- in its path), so the baseline is the slow, last run
    fs.writeFileSync(path.join(f.root, 'check.mjs'), `${CHECK}`.replace("let bad = 0;", "if (!process.cwd().includes('cand-')) await new Promise((r) => setTimeout(r, 2500));\nlet bad = 0;"));
    commitAll(f.root, 'slow on main');
    const t = await branchWith(f, 'T-9001', { 'violations.txt': `${NEW}\n` });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'blocked', v.summary);
    const done = Date.now();
    const dir = path.join(f.ctx.stateDir, 'premerge');
    const [name] = fs.readdirSync(dir).filter((n) => /^baseline-[0-9a-f]{12}-.*\.json$/.test(n));
    const at = fs.statSync(path.join(dir, name)).mtimeMs;
    assert.ok(at <= done - 2000, `dated ${done - at} ms before the end of the gate; the run took 2500 ms`);
  } finally { f.cleanup(); }
});
