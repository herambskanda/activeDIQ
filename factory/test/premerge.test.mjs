// The pre-merge gate (T-0941): a branch that adds a finding cannot merge while main is red for
// older ones, a branch that adds none can, and nothing merges when the gate cannot judge.
// The "CI" in the fixture repo is check.mjs: it prints one fitness-style finding per line of
// violations.txt (file|line|message) and one failed make target per line of targets.txt, to stderr,
// and exits 1 when it printed anything — the shape of `make -k ci` over fitness-profiles.
import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { blockedNote, classifyChanges, excuseRefFindings, extractFindings, findingKey, gateEnv, newFindings, readSurface, runPreMergeGate } from '../lib/premerge.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { listEntities, readRecentEvents } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

const CHECK = `import fs from 'node:fs';
const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split('\\n').filter(Boolean) : []);
let bad = 0;
for (const l of read('violations.txt')) {
  const [file, line, msg] = l.split('|');
  console.error(\`\${file}:\${line}: P1 (ADR-0002 fitness function): \${msg}\`);
  bad++;
}
if (process.env.SLOW_BASELINE && process.cwd().includes('.premerge/base-')) await new Promise((r) => setTimeout(r, 60000));
for (const l of read('raw.txt')) { console.error(l.replaceAll('/srv/wt/cand-T-1', process.cwd())); bad++; }
for (const t of read('targets.txt')) { console.error(\`make: *** [tools/ci/ci.mk:7: \${t}] Error 1\`); bad++; }
console.log('ok  \\tsome/package\\t0.123s');
process.exit(bad ? 1 : 0);
`;

const V = (file, line, msg) => `${file}|${line}|${msg}`;
const OLD1 = V('internal/a/x.go', 10, 'identifier "OnPremisesSID" names a deployment profile');
const OLD2 = V('internal/b/y.go', 20, 'os.Getenv reads an environment variable whose name is not a constant');
const NEW1 = V('internal/c/z.go', 5, 'identifier "CloudThing" names a deployment profile');

function setup({ gate = {}, main = [] } = {}) {
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['node', 'check.mjs'], timeout_minutes: 5, ...gate }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'check.mjs'), CHECK);
  fs.writeFileSync(path.join(f.root, 'violations.txt'), main.length ? `${main.join('\n')}\n` : '');
  commitAll(f.root, 'ci fixture');
  return f;
}

/** A ticket branch that rewrites violations.txt; returns the ticket. */
async function branchWith(f, id, violations, extra = {}) {
  const wt = await ensureWorktree(f.ctx, id);
  fs.writeFileSync(path.join(wt.path, 'violations.txt'), violations.length ? `${violations.join('\n')}\n` : '');
  fs.writeFileSync(path.join(wt.path, `work-${id}.txt`), 'work\n');
  for (const [file, text] of Object.entries(extra)) fs.writeFileSync(path.join(wt.path, file), text);
  commitAll(wt.path, `work ${id}`);
  return { id, title: `work ${id}`, wt };
}

// ---- finding keys ------------------------------------------------------------------------

test('finding keys drop positions, durations and the worktree path, and ignore pass lines', () => {
  const root = '/srv/wt/cand-T-1';
  const key = (l) => findingKey(l, [root]);
  assert.equal(key(`${root}/internal/a/x.go:10: P1 (ADR-0002 fitness function): bad`), '<root>/internal/a/x.go: P1 (ADR-0002 fitness function): bad');
  assert.equal(key('internal/a/x.go:10:3: P1 (ADR-0002 fitness function): bad'), key('internal/a/x.go:99:1: P1 (ADR-0002 fitness function): bad'));
  assert.equal(key('activation table P2: ACT (ADR-0002 fitness function): packaging/windows exists'), 'activation table P2: ACT (ADR-0002 fitness function): packaging/windows exists');
  assert.equal(key('make: *** [tools/ci/ci.mk:42: fitness-profiles] Error 1'), 'FAILED fitness-profiles');
  assert.equal(key('make[1]: *** [Makefile:3: sub] Error 2'), 'FAILED sub');
  assert.equal(key('--- FAIL: TestThing (0.12s)'), 'FAIL TestThing');
  assert.equal(key('FAIL\tgithub.com/x/y\t1.234s'), 'FAIL github.com/x/y');
  assert.equal(key('\x1b[31m  foo_test.go:12: got 1 want 2\x1b[0m'), 'foo_test.go: got 1 want 2');
  assert.equal(key('fitness-sso: FAIL: record O-4 missing'), 'fitness-sso: FAIL: record O-4 missing');
  for (const quiet of ['', 'ok  \tgithub.com/x/y\t0.4s', 'fitness-profiles: ok (P1,P4)', 'fitness-profiles: 93 violation(s); rules: adr', 'make: Target ci not remade because of errors.', 'go: downloading x v1', 'P3  ACTIVE, FAILING  EXISTS: internal/connector/ad']) {
    assert.equal(key(quiet), null, JSON.stringify(quiet));
  }
});

// T-2xxx: three fitness-tools pass lines that read as findings every run (none matched the existing
// quiet patterns, so they inflated every baseline and every candidate by the same fixed amount,
// worthless noise that was never a regression). Each tool's real failure line, right next to it, must
// still be reported.
test('fitness-stack F2 cross-build and fitness-update-offline pass lines are quiet; their failure siblings are not', () => {
  const key = (l) => findingKey(l);
  for (const quiet of [
    'fitness-stack: F2 CGO_ENABLED=0 go build ./... ok for linux/amd64 (.)',
    'fitness-stack: F2 CGO_ENABLED=0 go build -tags lab ./... ok for windows/arm64 (tools/apitools)',
    'fitness-update-offline: container has no network (connection refused, as required)',
    'fitness-sso: FIT-SSO-2 static half ok',
  ]) assert.equal(key(quiet), null, quiet);

  // F2's actual failure wording ("fails for", via the Violation.String() format) is a different
  // shape entirely and must still be reported.
  assert.equal(key('go.mod: F2 (ADR-0001 rule 2): CGO_ENABLED=0 go build ./... fails for linux/amd64: exit status 1'),
    'go.mod: F2 (ADR-0001 rule 2): CGO_ENABLED=0 go build ./... fails for linux/amd64: exit status 1');
  // fitness-update-offline failing for a real reason (not the expected network refusal) must still show.
  assert.equal(key('fitness-update-offline: artefact landed outside quarantine'), 'fitness-update-offline: artefact landed outside quarantine');
});

test('newFindings is a multiset difference', () => {
  const base = extractFindings('a.go:1: m\na.go:2: m\nb.go:3: n\n');
  assert.deepEqual(newFindings(base, extractFindings('a.go:9: m\na.go:8: m\nb.go:1: n\n')), []);
  assert.deepEqual(newFindings(base, extractFindings('a.go:9: m\na.go:8: m\na.go:7: m\nb.go:1: n\nc.go:1: o\n')), [
    { key: 'a.go: m', extra: 1, known: 2 }, { key: 'c.go: o', extra: 1, known: 0 },
  ]);
});

// ---- the gate ----------------------------------------------------------------------------

test('main red for known findings: a branch that adds one is refused naming it', async () => {
  const f = setup({ main: [OLD1, OLD2] });
  try {
    const t = await branchWith(f, 'T-0001', [OLD1, OLD2, NEW1]);
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'blocked');
    assert.equal(v.mode, 'new-findings');
    assert.deepEqual(v.findings, ['internal/c/z.go: P1 (ADR-0002 fitness function): identifier "CloudThing" names a deployment profile']);
    assert.match(blockedNote(v, 'main'), /CloudThing/);
    assert.ok(fs.existsSync(v.log) && fs.existsSync(v.baseLog));
    assert.equal(git(f.root, 'worktree', 'list').split('\n').length, 2, 'gate worktrees are removed (main + T-0001)');
  } finally { f.cleanup(); }
});

test('main red: a branch that adds none passes, even when the old findings move lines', async () => {
  const f = setup({ main: [OLD1, OLD2] });
  try {
    const moved = [V('internal/a/x.go', 11, 'identifier "OnPremisesSID" names a deployment profile'), OLD2.replace('|20|', '|44|')];
    const t = await branchWith(f, 'T-0001', moved);
    const v = await runPreMergeGate(f.ctx, t);
    assert.deepEqual([v.status, v.mode, v.findings], ['pass', 'ratchet', []]);
    const fewer = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', [OLD1]));
    assert.equal(fewer.status, 'pass', 'fixing an old finding is fine');
  } finally { f.cleanup(); }
});

test('a second copy of a known finding counts as new', async () => {
  const f = setup({ main: [OLD1] });
  try {
    const t = await branchWith(f, 'T-0001', [OLD1, V('internal/a/x.go', 30, 'identifier "OnPremisesSID" names a deployment profile')]);
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'blocked');
    assert.match(v.findings[0], /\(1 more than the 1 on main\)/);
  } finally { f.cleanup(); }
});

test('main green: a branch that adds a finding is refused; a clean one passes untouched', async () => {
  const f = setup();
  try {
    const bad = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', [NEW1]));
    assert.deepEqual([bad.status, bad.mode], ['blocked', 'main-green']);
    assert.match(bad.findings.join('\n'), /CloudThing/);
    const good = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', []));
    assert.deepEqual([good.status, good.mode], ['pass', 'green']);
  } finally { f.cleanup(); }
});

test('a job that was green on main and is now red is refused even with no finding line', async () => {
  const f = setup({ main: [OLD1] });
  try {
    const t = await branchWith(f, 'T-0001', [OLD1], { 'targets.txt': 'lint-go\n' });
    const v = await runPreMergeGate(f.ctx, t);
    assert.equal(v.status, 'blocked');
    assert.deepEqual(v.findings, ['FAILED lint-go']);
  } finally { f.cleanup(); }
});

test('a red run with nothing recognisable is refused rather than compared', async () => {
  const f = setup({ main: [OLD1], gate: { argv: ['node', '-e', 'console.error("boom"); process.exit(3)'] } });
  try {
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', [OLD1]));
    assert.deepEqual([v.status, v.mode], ['blocked', 'unrecognised']);
  } finally { f.cleanup(); }
});

test('the baseline run is cached per main commit', async () => {
  const f = setup({ main: [OLD1] });
  try {
    await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', [OLD1, NEW1]));
    const dir = path.join(f.ctx.stateDir, 'premerge');
    const cached = fs.readdirSync(dir).filter((n) => /^baseline-.*\.json$/.test(n));
    assert.equal(cached.length, 1);
    const baseLog = JSON.parse(fs.readFileSync(path.join(dir, cached[0]), 'utf8')).log;
    const logMtime = fs.statSync(baseLog).mtimeMs;
    const again = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', [OLD1, NEW1]));
    assert.equal(again.baseLog, baseLog, 'the cached baseline is used');
    assert.equal(fs.statSync(baseLog).mtimeMs, logMtime, 'not re-run');
  } finally { f.cleanup(); }
});

// T-2225: the gate shared ~/.cache/go-build with every worker; an entry evicted mid-run was judged as findings.
test('gate commands get a Go build cache of their own, not the shared one', async () => {
  const f = setup({ gate: { argv: ['node', 'cache.mjs'] } });
  try {
    const env = gateEnv(f.ctx);
    assert.equal(env.GOCACHE, path.join(f.ctx.stateDir, 'gocache'));
    assert.equal(env.PATH, process.env.PATH, 'the rest of the environment passes through');
    assert.equal(env.ACTIVEDIQ_TEST_PG_POOL, 'gate', 'the gate has PostgreSQL test slots of its own');
    // The command the gate actually spawns sees it (baseline and candidate runs both write a log).
    const t = await branchWith(f, 'T-0001', [], { 'cache.mjs': "console.log('GOCACHE=' + process.env.GOCACHE);\n" });
    const prev = process.env.GOCACHE; process.env.GOCACHE = '/shared/go-build';
    try { await runPreMergeGate(f.ctx, t); } finally { if (prev === undefined) delete process.env.GOCACHE; else process.env.GOCACHE = prev; }
    const logs = fs.readdirSync(path.join(f.ctx.stateDir, 'premerge')).filter((n) => n.endsWith('.log'));
    assert.ok(logs.length >= 1);
    for (const n of logs) {
      const text = fs.readFileSync(path.join(f.ctx.stateDir, 'premerge', n), 'utf8');
      if (n.includes('numbering')) continue;
      assert.match(text, new RegExp(`GOCACHE=${env.GOCACHE.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`), n);
      assert.doesNotMatch(text, /\/shared\/go-build/);
    }
  } finally { f.cleanup(); }
});

// T-0696: scratch trees were named cand-<ticket> and base-<main sha>, so a worker's dry run and the
// dispatcher's gate (or an orphaned make from a killed run) deleted each other's tree mid-run, and
// the truncated output was judged and cached as main's baseline.
const SLOW = `import fs from 'node:fs';
fs.writeFileSync('.alive', String(process.pid));
setTimeout(async () => {
  if (!fs.existsSync('.alive')) { console.error('tree.go:1: T0 (ADR-0002 fitness function): scratch tree vanished under the run'); process.exit(1); }
  await import('./check.mjs');
}, 1500);
`;

test('overlapping runs for the same ticket and main never share a scratch tree or a log', async () => {
  const f = setup({ main: [OLD1], gate: { argv: ['node', 'slow.mjs'] } });
  try {
    fs.writeFileSync(path.join(f.root, 'slow.mjs'), SLOW);
    commitAll(f.root, 'slow ci');
    const t = await branchWith(f, 'T-0001', [OLD1]);
    const [a, b] = await Promise.all([runPreMergeGate(f.ctx, t), runPreMergeGate(f.ctx, t)]);
    assert.deepEqual([a.status, a.mode, a.findings], ['pass', 'ratchet', []]);
    assert.deepEqual([b.status, b.mode, b.findings], ['pass', 'ratchet', []]);
    assert.notEqual(a.log, b.log, 'each run writes its own log');
    assert.notEqual(a.baseLog, b.baseLog, 'each uncached baseline run writes its own log');
    assert.equal(git(f.root, 'worktree', 'list').split('\n').length, 2, 'both runs removed their own trees');
  } finally { f.cleanup(); }
});

test('a run whose scratch tree is removed while it runs is not a verdict', async () => {
  const f = setup({ gate: { argv: ['node', '-e', "require('fs').rmSync(process.cwd(), { recursive: true, force: true })"] } });
  try {
    const t = await branchWith(f, 'T-0001', []);
    await assert.rejects(runPreMergeGate(f.ctx, t), /removed or replaced while the command ran/);
    const cached = fs.readdirSync(path.join(f.ctx.stateDir, 'premerge')).filter((n) => /^baseline-.*\.json$/.test(n));
    assert.deepEqual(cached, [], 'nothing cached');
  } finally { f.cleanup(); }
});

// ---- reusing a baseline (T-1378) ---------------------------------------------------------------

const baselineRuns = (f) => fs.readdirSync(path.join(f.ctx.stateDir, 'premerge')).filter((n) => /^baseline-[0-9a-f]{12}-.*\.log$/.test(n));

/** Commit `files` on main (the primary checkout). */
function advanceMain(f, files, message = 'main moves') {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(f.root, file)), { recursive: true });
    fs.writeFileSync(path.join(f.root, file), text);
  }
  commitAll(f.root, message);
}

const READER = '#!/bin/sh\n# a gate job that reads the ADRs\ngrep -r status knowledge/development/decisions\n';

test('main advanced by commits no gate job reads: the cached baseline is reused, no new baseline runs, and the summary says so', async () => {
  const f = setup({ main: [OLD1] });
  try {
    advanceMain(f, { 'tools/ci/adr-reader.sh': READER });
    const first = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', [OLD1, NEW1]));
    assert.equal(first.status, "blocked");
    assert.equal(baselineRuns(f).length, 1);
    advanceMain(f, {
      'knowledge/memory/state-of-the-product.md': 'memory\n',
      '.claude/agent-memory/director/x.md': 'memory\n',
      'factory/reports/digest.md': 'digest\n',
      'knowledge/development/standards/other.md': 'standards\n',
    });
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', [OLD1, NEW1]));
    assert.deepEqual([v.status, v.mode], ['blocked', 'new-findings']);
    assert.match(v.summary, /baseline: reused the cached run [0-9a-f]{12}-[0-9a-f]{10}: 4 path\(s\) changed since, none read by a gate job/);
    assert.equal(baselineRuns(f).length, 1, 'no new baseline run');
    assert.match(v.findings.join('\n'), /CloudThing/);
  } finally { f.cleanup(); }
});

test('a commit between the cached baseline and main that touches a path a gate job reads: the baseline is not reused', async () => {
  const cases = {
    'code under internal/': { 'internal/c/z.go': 'package c\n' },
    'a CI tool under tools/ci/': { 'tools/ci/other.sh': '#!/bin/sh\n' },
    'a migration': { 'migrations/0002_x.sql': 'select 1;\n' },
    'a knowledge file a gate job names (the ADR directory)': { 'knowledge/development/decisions/0011-x.md': 'status: ratified\n' },
    'a root file': { 'README.md': 'hi\n' },
  };
  for (const [what, files] of Object.entries(cases)) {
    const f = setup({ main: [OLD1] });
    try {
      advanceMain(f, { 'tools/ci/adr-reader.sh': READER });
      await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', [OLD1, NEW1]));
      assert.equal(baselineRuns(f).length, 1);
      advanceMain(f, { 'knowledge/memory/x.md': 'memory\n', ...files });
      const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', [OLD1, NEW1]));
      assert.equal(baselineRuns(f).length, 2, `${what}: a fresh baseline ran`);
      assert.match(v.summary, /ran a fresh baseline/, what);
    } finally { f.cleanup(); }
  }
});

test('the read surface is computed from the gate files: path literals and joined literals count, a bare root name and prose do not', async () => {
  const f = setup();
  try {
    advanceMain(f, {
      'tools/ci/a.sh': 'cat knowledge/business/licensing/register.md\nls .claude/agent-memory-local/\n',
      'tools/fitness/x/main.go': 'p := filepath.Join(root, "knowledge", "development", "architecture", "threat-model.md")\nskip := map[string]bool{"factory": true, "knowledge": true}\nglob := "garage/spike/*.go"\n',
      'lab/t.py': 'd = repo / "knowledge" / "business" / "partnerships"\n',
      'README.md': 'see knowledge/memory/lessons.md and factory/reports/x.md\n',
      '.gitignore': 'factory/state/\n',
      'knowledge/memory/lessons.md': 'knowledge/product/prd\n', // inside a root: not a gate file
    });
    const surface = await readSurface(f.root, 'main', ['knowledge', '.claude', 'factory', 'garage']);
    assert.deepEqual(surface, [
      '.claude/agent-memory-local', 'garage/spike', 'knowledge/business/licensing/register.md', 'knowledge/business/partnerships',
      'knowledge/development/architecture/threat-model.md',
    ]);
    const roots = ['knowledge', '.claude', 'factory', 'garage'];
    assert.equal(classifyChanges(['knowledge/memory/lessons.md', 'factory/reports/d.md', 'knowledge/business/licensing/other.md'], roots, surface).reusable, true);
    assert.deepEqual(classifyChanges(['knowledge/business/partnerships/acme.md'], roots, surface), { reusable: false, read: ['knowledge/business/partnerships/acme.md'] });
    assert.equal(classifyChanges(['knowledge/business/licensing/register.md'], roots, surface).reusable, false);
    assert.equal(classifyChanges(['tools/ci/ci.mk'], roots, surface).reusable, false, 'outside the roots is always read');
  } finally { f.cleanup(); }
});

test('a passing gate records the merge result as the baseline of the next main: the second half of a split train runs no baseline', async () => {
  const f = setup({ main: [OLD1] });
  try {
    const one = await branchWith(f, 'T-0001', [OLD1, NEW1.replace('CloudThing', 'Other')].slice(0, 1));
    const verdict = await runPreMergeGate(f.ctx, one);
    assert.deepEqual([verdict.status, verdict.mode], ['pass', 'ratchet']);
    assert.equal(baselineRuns(f).length, 1);
    git(f.root, 'merge', '--no-ff', '--no-edit', 'factory/T-0001');
    const next = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', [OLD1, NEW1]));
    assert.equal(next.status, 'blocked');
    assert.match(next.summary, /reused the cached run on the same tree/);
    assert.equal(baselineRuns(f).length, 1, 'the merged tree needed no baseline run');
  } finally { f.cleanup(); }
});

test('a baseline that cannot finish falls back to the nearest cached run: it may clear a branch, never refuse one', async () => {
  const f = setup({ main: [OLD1], gate: { timeout_minutes: 0.1 } });
  try {
    await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', [OLD1, NEW1]));
    advanceMain(f, { 'internal/c/z.go': 'package c\n' });
    process.env.SLOW_BASELINE = '1';
    const clear = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', [OLD1]));
    assert.deepEqual([clear.status, clear.mode], ['pass', 'ratchet']);
    assert.match(clear.summary, /timed out after 0\.1 minutes.*stands in, so the merge result can pass but not be refused/);
    await assert.rejects(runPreMergeGate(f.ctx, await branchWith(f, 'T-0003', [OLD1, NEW1])), /cannot tell whether main or the branch adds them[\s\S]*CloudThing/);
    assert.equal(git(f.root, 'worktree', 'list').split('\n').filter((l) => l.includes('.premerge')).length, 0, 'scratch worktrees removed');
  } finally { delete process.env.SLOW_BASELINE; f.cleanup(); }
});

test('a timeout throws: the gate never passes a branch it could not judge', async () => {
  const f = setup({ gate: { argv: ['node', '-e', 'setTimeout(() => {}, 60000)'], timeout_minutes: 0.005 } });
  try {
    const t = await branchWith(f, 'T-0001', []);
    await assert.rejects(runPreMergeGate(f.ctx, t), /timed out/);
    assert.equal(git(f.root, 'worktree', 'list').split('\n').length, 2, 'scratch worktree removed after the timeout');
  } finally { f.cleanup(); }
});

test('a branch that no longer merges cleanly is reported as a conflict', async () => {
  const f = setup();
  try {
    const t = await branchWith(f, 'T-0001', [], { 'shared.txt': 'from branch\n' });
    fs.writeFileSync(path.join(f.root, 'shared.txt'), 'from main\n');
    commitAll(f.root, 'main moves');
    assert.equal((await runPreMergeGate(f.ctx, t)).status, 'conflict');
  } finally { f.cleanup(); }
});

// ---- in the dispatcher ---------------------------------------------------------------------

async function finished(f, title, violations) {
  const t = createTicket(f.ctx, ticketInput({ title, status: 'ready' }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  fs.writeFileSync(path.join(wt.path, 'violations.txt'), violations.length ? `${violations.join('\n')}\n` : '');
  fs.writeFileSync(path.join(wt.path, `work-${t.id}.txt`), 'work\n');
  commitAll(wt.path, `work ${t.id}`);
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  return t;
}

test('the dispatcher reopens a ticket the gate refuses, leaves main alone, and merges one it passes', async () => {
  const f = setup({ main: [OLD1] });
  try {
    const bad = await finished(f, 'adds one', [OLD1, NEW1]);
    const ok = await finished(f, 'adds none', [OLD1]);
    const mainBefore = git(f.root, 'rev-parse', 'main');
    const d = new Dispatcher(f.ctx);
    d.shared = false;
    await d.mergePass(); // T-1297: both go in one train; the refusal splits it, so only `bad` is reopened
    await d.gateIdle();
    const out = Object.fromEntries(listEntities(f.ctx, 'tickets').map((t) => [t.id, t]));
    assert.deepEqual([out[bad.id].status, out[bad.id].stage_role], ['in_progress', 'backend-engineer']);
    assert.match(out[bad.id].notes.at(-1).text, /pre-merge gate refused the merge[\s\S]*CloudThing/);
    assert.equal(out[bad.id].links.merged, undefined, 'the refused ticket did not merge');
    assert.equal(git(f.root, 'status', '--porcelain', '--untracked-files=no'), '');
    assert.ok(out[ok.id].links.merged, 'the clean ticket merged');
    assert.match(readRecentEvents(f.ctx, 50).map((e) => e.text).join('\n'), /pre-merge gate passed \(ratchet\)/);
    assert.notEqual(git(f.root, 'rev-parse', 'main'), mainBefore);
    assert.equal(git(f.root, 'log', '--merges', '--format=%s', `${mainBefore}..main`).split('\n').length, 1, 'one merge commit, for the clean ticket only');
  } finally { f.cleanup(); }
});

test('when the gate cannot judge, the ticket stays done, unmerged, and is retried only later', async () => {
  const f = setup({ gate: { argv: ['node', '-e', 'setTimeout(() => {}, 60000)'], timeout_minutes: 0.005 } });
  try {
    const t = await finished(f, 'slow', []);
    const mainBefore = git(f.root, 'rev-parse', 'main');
    const d = new Dispatcher(f.ctx);
    d.shared = false;
    await d.mergePass();
    await d.gateIdle();
    const cur = listEntities(f.ctx, 'tickets').find((x) => x.id === t.id);
    assert.equal(cur.status, 'done');
    assert.equal(cur.links.merged, undefined);
    assert.equal(git(f.root, 'rev-parse', 'main'), mainBefore);
    await d.mergePass();
    assert.deepEqual(d.gateLanes, [], 'backing off: not retried at once');
  } finally { f.cleanup(); }
});


// ---- one fixture per violation shape (T-0973) --------------------------------------------------
// Every job in `make fitness` prints violations in the shape its Go type formats them (the Sprintf
// in tools/fitness/<job>). A shape findingKey does not recognise is red on main yet lets a new
// violation through, so each job has a sample line, copied from that format, and the table below
// must name every job of the target. `moved` is the same finding after a line moved; `other` is a
// different violation of the same job.
const JOBS = {
  'fitness-modules': {
    line: 'internal/compose/server/catalogue.go:7: [blueprint §2.5] internal/compose/server imports internal/modules/reports; only the generated modules.gen.go may name a module',
    moved: 'internal/compose/server/catalogue.go:9: [blueprint §2.5] internal/compose/server imports internal/modules/reports; only the generated modules.gen.go may name a module',
    other: 'internal/compose/server/catalogue.go:8: [blueprint §2.5] internal/compose/server imports internal/modules/directory; only the generated modules.gen.go may name a module',
  },
  'fitness-sso': {
    line: 'fitness-sso: FAIL: internal/platform/authn/sso/saml/x.go:12 imports github.com/crewjam/saml outside authn/sso/saml',
    moved: 'fitness-sso: FAIL: internal/platform/authn/sso/saml/x.go:12 imports github.com/crewjam/saml outside authn/sso/saml',
    other: 'fitness-sso: FAIL: go.mod: goxmldsig is below the v1.6.0 floor',
  },
  'fitness-stack': {
    line: 'go.mod: F4 (ADR-0001 rule 4): golang.org/x/text has no row in the licence register',
    moved: 'go.mod: F4 (ADR-0001 rule 4): golang.org/x/text has no row in the licence register',
    other: 'internal/platform/kekopen: F2 (ADR-0001 rule 2): platform adapter names a vendor',
  },
  'fitness-tenancy': {
    line: 'T2 public.widgets [rls-enabled]: tenant table has row level security disabled',
    moved: 'T2 public.widgets [rls-enabled]: tenant table has row level security disabled',
    other: 'T1 owner role [migrations-apply]: does not apply on an empty database as the migration role: boom',
  },
  'fitness-domain-keys': {
    line: 'X3 public.directory_user [dn-key]: table is keyed on a distinguished name',
    moved: 'X3 public.directory_user [dn-key]: table is keyed on a distinguished name',
    other: 'X5 public.audit_event [no-update]: an UPDATE grant exists on an append-only table',
  },
  'fitness-profiles': {
    line: 'internal/directory/inventory/objects.go:157: P1 (ADR-0002 fitness function): identifier "OnPremisesSyncRead" names a deployment profile ("onprem"); name the capability or the setting, never the profile (ADR-0002 rule 1)',
    moved: 'internal/directory/inventory/objects.go:200: P1 (ADR-0002 fitness function): identifier "OnPremisesSyncRead" names a deployment profile ("onprem"); name the capability or the setting, never the profile (ADR-0002 rule 1)',
    other: 'activation table P3: ACT (ADR-0002 fitness function): internal/connector/ad exists, the connector conformance check is deferred past its expiry',
  },
  'fitness-proto': {
    line: 'proto/skenzeriq/agent/v1/agent.proto:14:3: [AG4] field "blob" is bytes; policy data is typed',
    moved: 'proto/skenzeriq/agent/v1/agent.proto:20:3: [AG4] field "blob" is bytes; policy data is typed',
    other: 'proto/skenzeriq/agent/v1/agent.proto:30:3: [AG5] field "any" is google.protobuf.Any',
  },
  'fitness-safeprim': {
    line: 'internal/platform/jobs/queue.go:146: FF-SP2 [sqlconst] SQL argument of Exec is not a constant or reportsql.CompiledSQL',
    moved: 'internal/platform/jobs/queue.go:151: FF-SP2 [sqlconst] SQL argument of Exec is not a constant or reportsql.CompiledSQL',
    other: 'internal/platform/jobs/queue.go:200: FF-SP2 [dnstring] distinguished name built with fmt.Sprintf',
  },
  'fitness-corpus': {
    line: 'internal/directory/ldap/corpus/ldapfilter.jsonl: FF-SP4 [min-hostile]: unit p1.filter has 3 records with "hostile": true, needs 10',
    moved: 'internal/directory/ldap/corpus/ldapfilter.jsonl: FF-SP4 [min-hostile]: unit p1.filter has 3 records with "hostile": true, needs 10',
    other: 'internal/directory/ldap/corpus/ldapfilter.jsonl: FF-SP4 [retired]: retired record p1.filter/r7 needs supersededBy and reason',
  },
  'fitness-oracles': {
    line: 'attr.sid: FF-SP6 [pslit] record r12 rejected by the PowerShell parser: Unexpected token',
    moved: 'attr.sid: FF-SP6 [pslit] record r12 rejected by the PowerShell parser: Unexpected token',
    other: 'p1.filter: FF-SP6 [ldapfilter] record r3 does not parse',
  },
  'fitness-api': {
    line: 'web/src/api/open-enum.test.ts: [ADR-0004 A5] only the generated files and client.ts live in web/src/api (ADR-0004 rule 12); a hand-written client file is a private endpoint caller',
    moved: 'web/src/api/open-enum.test.ts: [ADR-0004 A5] only the generated files and client.ts live in web/src/api (ADR-0004 rule 12); a hand-written client file is a private endpoint caller',
    other: 'internal/platform/report/cell.go:5: [ADR-0004 A7] imports encoding/json (v1): product code uses encoding/json/v2',
  },
  'fitness-operation': {
    line: 'internal/platform/operation/step.go:40: O1 [rule 2] step escapes the operation kernel',
    moved: 'internal/platform/operation/step.go:44: O1 [rule 2] step escapes the operation kernel',
    other: 'internal/platform/operation/queue.go:9: O4 [rule 3] SQL is not constant',
  },
  'fitness-audit': {
    line: 'A1 audit_head [genesis-trigger]: audit_head has no genesis trigger',
    moved: 'A1 audit_head [genesis-trigger]: audit_head has no genesis trigger',
    other: 'A2 internal/platform/audit/chain_test.go [test-missing]: no test TestChainDetectsReorder',
  },
  'fitness-objectid': {
    line: 'internal/directory/x/y.go:12:9: conversion to authz.ObjectID is forbidden',
    moved: 'internal/directory/x/y.go:30:9: conversion to authz.ObjectID is forbidden',
    other: 'internal/directory/x/z.go:3:2: conversion to authz.ObjectID is forbidden',
  },
  'fitness-search': {
    line: 'internal/modules/reports/export/e.go:5 SE1 [scope-renderer]: ReadScope.Terms is called outside authz and store/reportsql',
    moved: 'internal/modules/reports/export/e.go:9 SE1 [scope-renderer]: ReadScope.Terms is called outside authz and store/reportsql',
    other: 'internal/modules/users/u.go:6 SE1 [scope-renderer]: Admits is called outside authz',
  },
  'fitness-grantbootstrap': {
    line: 'internal/modules/rbac/grant.go:55:4: reference to GrantBootstrap',
    moved: 'internal/modules/rbac/grant.go:70:4: reference to GrantBootstrap',
    other: 'internal/modules/rbac/grant.go:80:4: string mentions GrantBootstrap (reflection or code generation)',
  },
  'fitness-disclosure': {
    line: '.well-known/security.txt:7: Expires 2026-11-01T00:00:00Z is less than 30 days away; renew it (new Expires under a year ahead)',
    moved: '.well-known/security.txt:9: Expires 2026-11-01T00:00:00Z is less than 30 days away; renew it (new Expires under a year ahead)',
    other: 'SECURITY.md: missing (vulnerability disclosure policy): open SECURITY.md: no such file',
  },
  'fitness-packaging': {
    line: 'packaging/linux-oci/prepare-tls-dir.sh: directory is not mode 0700 afterwards',
    moved: 'packaging/linux-oci/prepare-tls-dir.sh: directory is not mode 0700 afterwards',
    other: 'packaging/linux-oci/compose.yml: the server must run as a numeric non-root user: "uid:gid"',
  },
  'fitness-host': {
    line: 'FAIL   HOST-IDENT                \n         - service account is root',
    moved: 'FAIL   HOST-IDENT                \n         - service account is root',
    other: 'FAIL   HOST-IDENT                \n         - the data directory is writable by the service group',
  },
  'fitness-agent-host': {
    line: 'A4  agent binary closure holds only allowlisted non-stdlib packages: FAIL\n    agent closure imports github.com/skenzeriq/activediq/internal/compose/tunnelbind, which is not on the allowlist tools/fitness/agenthost/closure-allow.txt (GOOS=windows)',
    moved: 'A4  agent binary closure holds only allowlisted non-stdlib packages: FAIL\n    agent closure imports github.com/skenzeriq/activediq/internal/compose/tunnelbind, which is not on the allowlist tools/fitness/agenthost/closure-allow.txt (GOOS=windows)',
    other: 'R3  agent modules import only allowlisted packages: FAIL\n    internal/modules/x imports os/exec',
  },
  'fitness-built-msi': {
    line: 'fitness-built-msi: dist/activeDIQ-agent.msi: ServiceInstall runs as LocalSystem',
    moved: 'fitness-built-msi: dist/activeDIQ-agent.msi: ServiceInstall runs as LocalSystem',
    other: 'fitness-built-msi: dist/activeDIQ-agent.msi: CustomAction runs a script',
  },
  'fitness-update': {
    line: 'tampered-artefact/online: accepted a bad update; want refusal "hash-mismatch"',
    moved: 'tampered-artefact/online: accepted a bad update; want refusal "hash-mismatch"',
    other: 'rollback/online: accepted a bad update; want refusal "rollback"',
  },
  'fitness-update-offline': {
    line: 'tampered-artefact/offline: accepted a bad update; want refusal "hash-mismatch"',
    moved: 'tampered-artefact/offline: accepted a bad update; want refusal "hash-mismatch"',
    other: 'fitness-update-offline: FAIL: the container reached the network under --network none',
  },
  'fitness-keys': {
    line: 'internal/platform/keys/keys.go:88 FF-KEY-2 [owner]: tenant_keys is touched outside internal/platform/keys',
    moved: 'internal/platform/keys/keys.go:91 FF-KEY-2 [owner]: tenant_keys is touched outside internal/platform/keys',
    other: 'internal/compose/server/kek.go:12 FF-KEY-3 [kek-config]: KEK config is read outside the composition root',
  },
  'fitness-fleet-ca-scope': {
    line: 'internal/platform/fleetca/sign.go:30 FCS-1 [key-use]: the server CA key is unsealed outside SignServerLeaf',
    moved: 'internal/platform/fleetca/sign.go:34 FCS-1 [key-use]: the server CA key is unsealed outside SignServerLeaf',
    other: 'migrations/0090.sql:4 FCS-5 [tenant-id]: fleet_server_ca is installation scope: no tenant_id column',
  },
  'fitness-merge-order': {
    line: 'M5: FAIL T-1002 (9f3c2ab01) merged before its dependency T-1001 reached main',
    moved: 'M5: FAIL T-1002 (0d41e7c55) merged before its dependency T-1001 reached main',
    other: 'M5: FAIL T-1003 (51aa90be2) merged before its dependency T-1001 reached main',
  },
  'fitness-search': {
    line: 'internal/modules/inventory/x.go:20 SE1 [scope-renderer]: ReadScope.Terms is called outside store/reportsql',
    moved: 'internal/modules/inventory/x.go:27 SE1 [scope-renderer]: ReadScope.Terms is called outside store/reportsql',
    other: 'internal/store/search/q.go:9 SE2 [like-operand]: the pattern bound to LIKE is not store.LikePattern',
  },
  'fitness-reports': {
    line: 'internal/modules/reports/run/x.go:20 RP2 [readscope]: ReadScope.Terms is called outside authz and reportsql',
    moved: 'internal/modules/reports/run/x.go:25 RP2 [readscope]: ReadScope.Terms is called outside authz and reportsql',
    other: 'internal/platform/report/library/LOCK RP7 [append-only]: library/LOCK lost an entry against main',
  },
  // tools/fitness/connectorrepl: Violation.String "<pos>: [<rule>] <message>".
  'fitness-connector-repl': {
    line: 'internal/directory/sync/pull.go:40: [RX1] imports encoding/xml outside the one replication XML parser',
    moved: 'internal/directory/sync/pull.go:97: [RX1] imports encoding/xml outside the one replication XML parser',
    other: 'internal/directory/sync/push.go:12: [RX1] imports encoding/xml outside the one replication XML parser',
  },
  // tools/fitness/groupmember: Violation.String "<where> <check>: <message>"; <where> is a file, a directory or file:line.
  'fitness-group-member': {
    line: 'internal/directory/client/write.go:88 GM2: kindTable row for add_member has no class (TM §6.9 rule 4)',
    moved: 'internal/directory/client/write.go:131 GM2: kindTable row for add_member has no class (TM §6.9 rule 4)',
    other: 'internal/directory/client/write.go:88 GM2: kindTable row for remove_member has no class (TM §6.9 rule 4)',
  },
  // factory/lib/fitness-merge-order.mjs, M5. The merge commit's hash is new on every candidate.
  'fitness-merge-order': {
    line: 'M5: FAIL T-0001 (abcdef123) merged before its dependency T-0002 reached main',
    moved: 'M5: FAIL T-0001 (0123456fe) merged before its dependency T-0002 reached main',
    other: 'M5: FAIL T-0003 (abcdef123) merged before its dependency T-0002 reached main',
  },
  // A `go test -run` over five platform tests in internal/compose/server: each violation is a t.Errorf line.
  // (Its `--- FAIL: <test>` names are read as for `test-go`.)
  'fitness-platform-scope': {
    line: '    scopeclass_drift_test.go:95: platform permission platform.tenant.create is in a built-in role',
    moved: '    scopeclass_drift_test.go:132: platform permission platform.tenant.create is in a built-in role',
    other: '    scopeclass_drift_test.go:95: platform permission platform.tenant.delete is in a built-in role',
  },
  // tools/fitness/search: Violation.String "<where> <check> [<rule>]: <message>".
  'fitness-search': {
    line: 'internal/directory/search/query.go:40 SE1 [filter]: SQL built by concatenation',
    moved: 'internal/directory/search/query.go:77 SE1 [filter]: SQL built by concatenation',
    other: 'internal/directory/search/page.go:40 SE1 [filter]: SQL built by concatenation',
  },
};

const fitnessTargets = () => {
  const mk = fs.readFileSync(path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../tools/ci/ci.mk'), 'utf8');
  const m = /^fitness:\s*(.*?)\s*##/m.exec(mk);
  assert.ok(m, 'tools/ci/ci.mk defines the fitness target');
  // The recipe also runs fitness-modules; the others are prerequisites.
  return new Set([...m[1].split(/\s+/).filter(Boolean), 'fitness-modules']);
};

test('every job in make fitness has a violation fixture, so none is red on main but unratcheted', () => {
  const targets = fitnessTargets();
  const have = new Set(Object.keys(JOBS));
  assert.deepEqual([...targets].filter((t) => !have.has(t)).sort(), [], 'a fitness job has no fixture: add its violation line to JOBS in factory/test/premerge.test.mjs, and make findingKey recognise the shape');
  assert.deepEqual([...have].filter((t) => !targets.has(t)).sort(), [], 'a fixture names a job that is not in make fitness: delete it');
});

for (const [job, s] of Object.entries(JOBS)) {
  test(`${job}: a violation is a finding, a moved one is the same finding, another one is new`, () => {
    // A sample is one violation: a line, or a heading with one indented line under it.
    const only = (text) => { const k = [...extractFindings(text).keys()]; assert.equal(k.length, 1, `${job}: expected one finding in ${JSON.stringify(text)}, got ${JSON.stringify(k)}`); return k[0]; };
    const key = only(s.line);
    assert.equal(only(s.moved), key, 'a line number is not part of the finding');
    assert.notEqual(only(s.other), key);
    // The job's summary and progress lines are not findings.
    const name = job.replace(/^fitness-/, '');
    for (const quiet of [`fitness-${name}: 3 violation(s); rules: x`, `fitness-${name}: ok (X1)`, `fitness-${name}: FAIL: 2 problem(s)`]) {
      assert.equal(findingKey(quiet), null, quiet);
    }
    const base = extractFindings(`${s.line}\nmake: *** [tools/ci/ci.mk:9: ${job}] Error 1\n`);
    assert.deepEqual(newFindings(base, extractFindings(`${s.moved}\nmake: *** [tools/ci/ci.mk:9: ${job}] Error 1\n`)), []);
    assert.deepEqual(newFindings(base, extractFindings(`${s.line}\n${s.other}\nmake: *** [tools/ci/ci.mk:9: ${job}] Error 1\n`)).map((f) => f.key), [only(s.other)]);
  });
}

// One test and one fixture repo per job. This used to be a single test that walked all of JOBS
// against one repo, two gate runs and a baseline run per job (T-1365): 47 s idle and up to 137 s
// under CPU load, the longest single test in the suite, with main's history carrying every earlier
// job's violation and a failure that did not name the job it came from. Now each job is isolated
// (no order dependence), a failure names its job, and the jobs run four at a time, so the file's
// wall time stops scaling with load times the number of jobs.
describe('through the gate, one violation added to a job is refused naming it, and a moved one passes', { concurrency: 4 }, () => {
  for (const [job, { line, moved, other }] of Object.entries(JOBS)) {
    test(job, async () => {
      const f = setup({ main: [] });
      try {
        fs.writeFileSync(path.join(f.root, 'raw.txt'), `${line}\n`);
        commitAll(f.root, `main is red in ${job}`);
        const refused = await branchWith(f, 'T-0001', [], { 'raw.txt': `${line}\n${other}\n` });
        const v = await runPreMergeGate(f.ctx, refused);
        assert.deepEqual([v.status, v.mode, v.findings], ['blocked', 'new-findings', [...extractFindings(other).keys()]], job);
        assert.match(blockedNote(v, 'main'), /New findings/, job);
        const same = await branchWith(f, 'T-0002', [], { 'raw.txt': `${moved}\n` });
        const p = await runPreMergeGate(f.ctx, same);
        assert.deepEqual([p.status, p.mode], ['pass', 'ratchet'], job);
      } finally { f.cleanup(); }
    });
  }
});


// ---- the non-fitness jobs of make ci (T-1470) ---------------------------------------------------------
// `make -k ci` runs more than make fitness. Each job below prints findings in its tool's own shape; a
// shape findingKey cannot key is red on main yet lets a new finding through (only `FAILED <target>` would
// be compared). Fixtures marked "recorded" are the real tool's output (factory/test/fixtures/ci-output/);
// the others copy the format string of the tool's source, named in the comment.
const here = path.dirname(fileURLToPath(import.meta.url));
const recorded = (name) => fs.readFileSync(path.join(here, 'fixtures', 'ci-output', name), 'utf8');

// What two runs of an unchanged tree do differently: line numbers move, durations, clock times, temp
// dirs and content hashes change.
const noisy = (text) => text
  .replace(/(\.\w+):(\d+)(?=:|\s|$)/gm, (_, ext, n) => `${ext}:${Number(n) + 7}`)
  .replace(/\((\d+),(\d+)\)/g, (_, a, b) => `(${Number(a) + 7},${b})`)
  .replace(/^(\s+)(\d+):(\d+)(\s+(?:error|warning))/gm, (_, sp, l, c, rest) => `${sp}${Number(l) + 7}:${c}${rest}`)
  .replace(/\b\d+\.\d+s\b/g, '9.99s')
  .replace(/\b\d{1,2}:\d\d:\d\d\b/g, '23:59:58')
  .replace(/\b\d{1,2}:\d\dAM\b/g, '11:58PM')
  .replace(/\b[0-9a-f]{16}\b/g, 'feedfacefeedface')
  .replace(/\/tmp\/ws\b/g, '/tmp/other-run');

const gitleaks = (history, worktree) => `>> history scan\n${history}>> worktree scan (tracked + untracked, gitignored excluded)\n${worktree}SECRET SCAN FAILED\n`;
const LEAK = '9:44AM WRN leaks found: ';
const CI_JOBS = {
  'lint-go': {
    base: recorded('gofmt-check.txt'),
    added: `${recorded('gofmt-check.txt')}internal/other/new.go\n`,
    names: /gofmt-check: internal\/other\/new\.go is not formatted/,
  },
  'lint-web:tsc': {
    base: recorded('tsc.txt'),
    added: `${recorded('tsc.txt')}src/other.ts(3,1): error TS2304: Cannot find name 'x'.\n`,
    names: /web\/src\/other\.ts: TS2304/,
  },
  'lint-web:eslint': {
    base: recorded('eslint.txt'),
    added: `${recorded('eslint.txt').trimEnd()}\n\n/srv/wt/cand-T-1/web/src/other.ts\n  9:1  error  Unexpected any  @typescript-eslint/no-explicit-any\n`,
    names: /web\/src\/other\.ts: eslint @typescript-eslint\/no-explicit-any: Unexpected any/,
  },
  'lint-web:prettier': {
    base: recorded('prettier.txt'),
    added: recorded('prettier.txt').replace('[warn] Code style', '[warn] src/other.tsx\n[warn] Code style'),
    names: /web\/src\/other\.tsx: prettier: not formatted/,
  },
  // tools/gen/modules/main.go: "gen-modules: " + the error; the proto and api generators print the same prefix.
  'gen-check': {
    base: 'gen-proto: internal/proto/connector.pb.go is stale or hand-edited: run `make gen-proto`\n',
    added: 'gen-proto: internal/proto/connector.pb.go is stale or hand-edited: run `make gen-proto`\ngen-proto: internal/proto/extra.pb.go is orphaned: no proto/ file produces it\n',
    names: /gen-proto: internal\/proto\/extra\.pb\.go is orphaned/,
  },
  'gen-modules-check': {
    base: 'gen-modules: internal/platform/store/owners/owners.gen.tsv is stale or hand-edited: it differs from what the migrations produce (run `make gen-modules` and commit it)\n',
    added: 'gen-modules: internal/platform/store/owners/owners.gen.tsv is stale or hand-edited: it differs from what the migrations produce (run `make gen-modules` and commit it)\ngen-modules: migrations/0090_x.sql has no `-- write-class: x config|system` line\n',
    names: /gen-modules: migrations\/0090_x\.sql has no/,
  },
  'gen-api-check': {
    base: 'gen-api: web/src/api/schema.gen.ts is stale (run `make gen-api`)\n',
    added: 'gen-api: web/src/api/schema.gen.ts is stale (run `make gen-api`)\ngen-api: internal/platform/apihost/spec/openapi.gen.json is missing (run `make gen-api`)\n',
    names: /gen-api: internal\/platform\/apihost\/spec\/openapi\.gen\.json is missing/,
  },
  // vacuum's default report: a table of the rules that fire and how often (no per-finding lines).
  'lint-api': {
    base: recorded('vacuum.txt'),
    added: recorded('vacuum.txt').replace(/( operation-tags\s+)2/, '$13'),
    names: /lint-api: operation-tags\s+\(1 more than the 2 on main\)/,
  },
  'test-go': {
    base: recorded('go-test.txt'),
    added: `${recorded('go-test.txt')}--- FAIL: TestNew (0.00s)\n    new_test.go:9: nope\nFAIL\tgt.other\t0.1s\n`,
    names: /FAIL gt\.other TestNew/,
    fresh: 3, // the package, the test and its message
  },
  'test-web': {
    base: recorded('vitest.txt'),
    added: recorded('vitest.txt').replace('\n Test Files', '\n FAIL  src/other.test.ts > other suite > other test\n\n Test Files'),
    names: /vitest FAIL src\/other\.test\.ts > other suite > other test/,
  },
  'build-web': {
    // vite's message for an import it cannot resolve.
    base: 'error during build:\n[vite]: Rollup failed to resolve import "./missing" from "src/main.tsx".\n',
    added: 'error during build:\n[vite]: Rollup failed to resolve import "./missing" from "src/main.tsx".\n[vite]: Rollup failed to resolve import "./gone" from "src/app.tsx".\n',
    names: /vite build: Rollup failed to resolve import "\.\/gone"/,
  },
  'workflows-check': {
    base: recorded('workflows-check.txt'),
    added: `${recorded('workflows-check.txt')}.github/workflows/release.yml: continue-on-error disables a gate\n`,
    names: /\.github\/workflows\/release\.yml: continue-on-error disables a gate/,
  },
  'secrets-scan': {
    // gitleaks prints only a count (the findings are redacted and no report is written).
    base: gitleaks(`${LEAK}1\n`, '9:44AM INF no leaks found\n'),
    added: gitleaks(`${LEAK}1\n`, `${LEAK}1\n`),
    names: /secrets-scan: leak found in the worktree scan/,
  },
  'secrets-scan:more': {
    base: gitleaks(`${LEAK}2\n`, '9:44AM INF no leaks found\n'),
    added: gitleaks(`${LEAK}3\n`, '9:44AM INF no leaks found\n'),
    names: /secrets-scan: leak found in the history scan {2}\(1 more than the 2 on main\)/,
  },
  // tools/vulnscan/scan.go: "<OSV>: called through <function> in <module> <version> (<fix>). <summary>. Upgrade, …"
  'vuln-scan': {
    base: 'GO-2026-0001: called through x509.Parse in stdlib go1.27.0 (fixed in go1.27.1). Parsing panics. Upgrade, or add an entry to tools/ci/vuln-allow.json with a reason, a ticket and an expiry\n',
    added: 'GO-2026-0001: called through x509.Parse in stdlib go1.27.0 (fixed in go1.27.1). Parsing panics. Upgrade, or add an entry to tools/ci/vuln-allow.json with a reason, a ticket and an expiry\nGO-2026-0002: called through yaml.Unmarshal in gopkg.in/yaml.v3 v3.0.0 (fixed in v3.0.1). Alias bomb. Upgrade, or add an entry to tools/ci/vuln-allow.json with a reason, a ticket and an expiry\n',
    names: /vuln-scan: GO-2026-0002: called through yaml\.Unmarshal/,
  },
  'fuzz-saml': {
    base: recorded('fuzz-target.txt'),
    added: `${recorded('fuzz-target.txt')}fuzz-target: FuzzOther FAILED in internal/other (exit 1)\n`,
    names: /fuzz-target: FuzzOther FAILED in internal\/other/,
  },
  'lab-test-unit': {
    base: recorded('unittest-v.txt'),
    added: `${recorded('unittest-v.txt')}FAIL: test_new (test_x.T.test_new)\nFAIL: override found outside lab/seed/schema-seed.sh\n`.replace(/\nFAIL: override.*$/m, ''),
    names: /unittest FAIL: test_x\.T\.test_new/,
  },
  'lab-test-windows-unit': {
    // lab/windows/tests/test_with_dc1_lock.sh prints `FAIL <case>` and a summary.
    base: `${recorded('unittest.txt')}FAIL the lock is released when the wrapped command fails\nwith-dc1-lock: 1 case(s) FAILED\n`,
    added: `${recorded('unittest.txt')}FAIL the lock is released when the wrapped command fails\nFAIL a second holder waits\nwith-dc1-lock: 2 case(s) FAILED\n`,
    names: /lab-test: FAIL a second holder waits/,
  },
  // tools/ci/proof.sh: "PROOF FAILED: <name> — <why>" then the gate's own output indented.
  'ci-proof': {
    base: 'PROOF FAILED: fitness-safeprim on the repository itself — the gate rejected clean input\n    internal/platform/notify/delivery/dispatch.go:116: [FF-SP3] sql-shape: built by concatenation\nci-proof: 1 proof(s) failed\n',
    added: 'PROOF FAILED: fitness-safeprim on the repository itself — the gate rejected clean input\n    internal/platform/notify/delivery/dispatch.go:116: [FF-SP3] sql-shape: built by concatenation\nPROOF FAILED: gofmt-check on an unformatted file — the gate accepted a violation\nci-proof: 2 proof(s) failed\n',
    names: /ci-proof: gofmt-check on an unformatted file — the gate accepted a violation/,
  },
};

/** The leaf jobs of `make ci` apart from the fitness ones: `ci:` prerequisites with ci-fast, ci-full and the umbrella targets expanded. */
const ciJobs = () => {
  const mk = fs.readFileSync(path.resolve(here, '../../tools/ci/ci.mk'), 'utf8');
  const prereqs = (name) => {
    const m = new RegExp(`^${name}:\\s*(.*?)\\s*##`, 'm').exec(mk);
    assert.ok(m, `tools/ci/ci.mk defines the ${name} target`);
    return m[1].split(/\s+/).filter(Boolean);
  };
  const expand = { lint: ['lint-go', 'lint-web'], test: ['test-go', 'test-web'], build: ['build-web'] };
  const leaves = prereqs('ci').flatMap((t) => (t === 'ci-fast' || t === 'ci-full' ? prereqs(t) : [t]));
  return new Set(leaves.flatMap((t) => expand[t] ?? [t]).filter((t) => !t.startsWith('fitness')));
};

test('every non-fitness job of make ci has a fixture, so none is red on main but unratcheted', () => {
  const have = new Set(Object.keys(CI_JOBS).map((k) => k.split(':')[0]));
  assert.deepEqual([...ciJobs()].filter((t) => !have.has(t)).sort(), [], 'a make ci job has no fixture: add its output to CI_JOBS in factory/test/premerge.test.mjs (recorded from the tool), and make findingKey/extractFindings key it');
  assert.deepEqual([...have].filter((t) => !ciJobs().has(t)).sort(), [], 'a fixture names a job that is not in make ci: delete it');
});

const entries = (text) => [...extractFindings(text, ['/srv/wt/cand-T-1'])].sort(([a], [b]) => (a < b ? -1 : 1));

for (const [job, s] of Object.entries(CI_JOBS)) {
  test(`${job}: the output has stable keys, a moved or re-timed run is the same finding set, one more is new and named`, () => {
    const base = extractFindings(s.base, ['/srv/wt/cand-T-1']);
    assert.ok(base.size > 0, `${job}: the recorded output has no finding`);
    for (const k of base.keys()) assert.doesNotMatch(k, /\b\d{1,2}:\d\d:\d\d\b|\/tmp\/ws|[0-9a-f]{16}|\(\d+\.\d+s\)/, `a key carries run-specific text: ${k}`);
    assert.deepEqual(entries(noisy(s.base)), entries(s.base), `${job}: positions, times, temp dirs and hashes must not change the keys`);
    assert.deepEqual(entries(s.base), entries(s.base), 'two runs of the same output give the same keys');
    const fresh = newFindings(base, extractFindings(s.added, ['/srv/wt/cand-T-1']));
    assert.equal(fresh.length, s.fresh ?? 1, `${job}: the new finding, got ${JSON.stringify(fresh)}`);
    assert.match(fresh.map((x) => `${x.key}${x.known ? `  (${x.extra} more than the ${x.known} on main)` : ''}`).join('\n'), s.names);
    assert.equal(newFindings(base, extractFindings(noisy(s.added), ['/srv/wt/cand-T-1'])).length, s.fresh ?? 1, `${job}: a re-timed run with one more finding still has exactly one new finding`);
  });
}

test('a failing test in another package with a known test name is a new finding', () => {
  const base = extractFindings('--- FAIL: TestRun (0.00s)\nFAIL\tgithub.com/x/a\t0.1s\n');
  const head = extractFindings('--- FAIL: TestRun (0.00s)\nFAIL\tgithub.com/x/a\t0.1s\n--- FAIL: TestRun (0.00s)\nFAIL\tgithub.com/x/b\t0.2s\n');
  assert.deepEqual(newFindings(base, head).map((f) => f.key), ['FAIL github.com/x/b', 'FAIL github.com/x/b TestRun']);
});

test('through the gate, one finding added to any make ci job is refused naming the job, and a re-timed baseline passes', async () => {
  const f = setup({});
  try {
    let n = 0;
    for (const [job, { base, added, names, fresh }] of Object.entries(CI_JOBS)) {
      n += 1;
      fs.writeFileSync(path.join(f.root, 'raw.txt'), base);
      commitAll(f.root, `main is red in ${job}`);
      const refused = await branchWith(f, `T-8${String(n).padStart(2, '0')}1`, [], { 'raw.txt': added });
      const v = await runPreMergeGate(f.ctx, refused);
      assert.deepEqual([v.status, v.mode], ['blocked', 'new-findings'], job);
      assert.equal(v.findings.length, fresh ?? 1, `${job}: ${JSON.stringify(v.findings)}`);
      assert.match(v.findings.join('\n'), names, job);
      assert.match(blockedNote(v, 'main'), /New findings/, job);
      const same = await branchWith(f, `T-8${String(n).padStart(2, '0')}2`, [], { 'raw.txt': noisy(base) });
      const p = await runPreMergeGate(f.ctx, same);
      assert.deepEqual([p.status, p.mode], ['pass', 'ratchet'], job);
    }
  } finally { f.cleanup(); }
});

test('T-1495: a failing target with no recognised finding keys its last line; a changed line is new, an unchanged one passes', () => {
  const log = (line) => `${line}\nmake: *** [tools/ci/ci.mk:9: sbom] Error 1\n`;
  const base = extractFindings(log('syft: unexpected format at 12:3'));
  assert.deepEqual(newFindings(base, extractFindings(log('syft: unexpected format at 99:7'))), []);
  assert.deepEqual(newFindings(base, extractFindings(log('syft: something else broke'))).map((f) => f.key), ['FAILED sbom: syft: something else broke']);
  // the line belongs to its own target only; a recognised finding suppresses the fallback
  const two = extractFindings('boom a\nmake: *** [x.mk:1: a] Error 1\nboom b\nmake: *** [x.mk:2: b] Error 1\n');
  assert.deepEqual([...two.keys()].sort(), ['FAILED a', 'FAILED a: boom a', 'FAILED b', 'FAILED b: boom b']);
  assert.deepEqual([...extractFindings('a.go:1: m\nmake: *** [x.mk:1: a] Error 1\n').keys()].sort(), ['FAILED a', 'a.go: m']);
  // no output before the make line (nested make): only the target
  assert.deepEqual([...extractFindings('make[1]: Leaving directory\nmake: *** [x.mk:1: a] Error 1\n').keys()], ['FAILED a']);
});

test('a fixed finding shrinks the baseline, and putting it back is refused: the baseline never grows silently', async () => {
  const f = setup({ main: [OLD1, OLD2] });
  try {
    const fix = await branchWith(f, 'T-0001', [OLD1]);
    const v = await runPreMergeGate(f.ctx, fix);
    assert.deepEqual([v.status, v.mode], ['pass', 'ratchet']);
    git(f.root, 'merge', '--no-ff', '--no-edit', 'factory/T-0001');
    const back = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', [OLD1, OLD2]));
    assert.deepEqual([back.status, back.mode], ['blocked', 'new-findings']);
    assert.deepEqual(back.findings, ['internal/b/y.go: P1 (ADR-0002 fitness function): os.Getenv reads an environment variable whose name is not a constant']);
  } finally { f.cleanup(); }
});

// ---- findings that come from repo refs (T-1422) ------------------------------------------
// P7 lists the branches of the checkout, and the gate's scratch worktree shares the main repo's refs.
// refs-check.mjs does what `make fitness-profiles` does for P7: one finding per branch that is not
// main or factory/T-NNNN, then the failed make target; violations.txt adds ordinary profile findings.

const REFS_CHECK = `import fs from 'node:fs';
import { execFileSync } from 'node:child_process';
const heads = execFileSync('git', ['for-each-ref', '--format=%(refname:short)', 'refs/heads'], { encoding: 'utf8' }).split('\\n').filter(Boolean);
let bad = 0;
const read = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8').split('\\n').filter(Boolean) : []);
for (const l of read('violations.txt')) {
  const [file, line, msg] = l.split('|');
  console.error(\`\${file}:\${line}: P1 (ADR-0002 fitness function): \${msg}\`);
  bad++;
}
for (const b of heads.filter((h) => !/^(main|factory\\/T-\\d+)$/.test(h))) {
  console.error(\`branch \${b}: P7 (ADR-0002 fitness function): branch "\${b}" is not main or factory/T-NNNN; one codebase, no long-lived variant branches (ADR-0002 rule 1). Delete it, or rename the ticket branch\`);
  bad++;
}
if (bad) {
  console.error(\`fitness-profiles: \${bad} violation(s); rules: knowledge/development/decisions/0002-deployment-model.md (Fitness function)\`);
  console.error('make: *** [tools/ci/ci.mk:83: fitness-profiles] Error 1');
}
process.exit(bad ? 1 : 0);
`;

function setupRefs({ main = [] } = {}) {
  const f = setup({ main, gate: { argv: ['node', 'refs-check.mjs'] } });
  fs.writeFileSync(path.join(f.root, 'refs-check.mjs'), REFS_CHECK);
  commitAll(f.root, 'refs fixture');
  return f;
}

const REF_LINE = (b) => `branch ${b}: P7 (ADR-0002 fitness function): branch "${b}" is not main or factory/T-NNNN; one codebase, no long-lived variant branches (ADR-0002 rule 1). Delete it, or rename the ticket branch`;

test('excuseRefFindings drops branch findings and the profiles target they fail, keeps the candidate\'s own branch and other profile findings', () => {
  const ref = (b) => findingKey(REF_LINE(b));
  const target = findingKey('make: *** [tools/ci/ci.mk:83: fitness-profiles] Error 1');
  const p1 = findingKey('internal/c/z.go:5: P1 (ADR-0002 fitness function): identifier "CloudThing" names a deployment profile');
  const other = findingKey('make: *** [tools/ci/ci.mk:9: fitness-tenancy] Error 1');
  const m = (...keys) => new Map(keys.map((k) => [k, 1]));

  let r = excuseRefFindings(m(ref('ui/final-look'), ref('x/y'), target), ['factory/T-0001']);
  assert.deepEqual([...r.kept.keys()], []);
  assert.deepEqual(r.excused, ['ui/final-look', 'x/y']);

  r = excuseRefFindings(m(ref('ui/final-look'), target, p1, other), []);
  assert.deepEqual([...r.kept.keys()].sort(), [p1, target, other].sort(), 'a real profiles finding keeps its failed target');

  r = excuseRefFindings(m(ref('factory/BAD-1'), target), ['factory/BAD-1']);
  assert.deepEqual([...r.kept.keys()].sort(), [ref('factory/BAD-1'), target].sort(), "the candidate's own branch stays a finding");
  assert.deepEqual(r.excused, []);

  r = excuseRefFindings(m(target), []);
  assert.deepEqual([...r.kept.keys()], [target], 'a failed target with no branch finding is untouched');
});

for (const mainViolations of [[], [OLD1]]) {
  test(`a non-factory branch created after the cached baseline does not refuse a candidate that adds none (main ${mainViolations.length ? 'red' : 'green'})`, async () => {
    const f = setupRefs({ main: mainViolations });
    try {
      // the first gate run caches the baseline for this main tree (a green pass records it too)
      const first = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', mainViolations));
      assert.equal(first.status, 'pass');
      git(f.root, 'branch', 'ui/final-look', 'main');
      git(f.root, 'branch', 'T-1416-fix-boot-test', 'main');
      const second = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', mainViolations));
      assert.equal(second.status, 'pass', `${second.summary}\n${second.findings.join('\n')}`);
      assert.match(second.summary, /not counted.*T-1416-fix-boot-test, ui\/final-look/);
    } finally { f.cleanup(); }
  });
}

test('a stray branch does not hide a finding the candidate does add', async () => {
  const f = setupRefs();
  try {
    await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', []));
    git(f.root, 'branch', 'ui/final-look', 'main');
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'T-0002', [NEW1]));
    assert.equal(v.status, 'blocked');
    const text = v.findings.join('\n');
    assert.match(text, /CloudThing/);
    assert.doesNotMatch(text, /ui\/final-look/);
  } finally { f.cleanup(); }
});

test("a candidate whose own branch is not main or factory/T-NNNN is still refused by P7", async () => {
  const f = setupRefs();
  try {
    await runPreMergeGate(f.ctx, await branchWith(f, 'T-0001', []));
    git(f.root, 'branch', 'ui/final-look', 'main');
    const v = await runPreMergeGate(f.ctx, await branchWith(f, 'BAD-1', []));
    assert.equal(v.status, 'blocked');
    const text = v.findings.join('\n');
    assert.match(text, /branch factory\/BAD-1: P7/);
    assert.doesNotMatch(text, /ui\/final-look/);
  } finally { f.cleanup(); }
});

test('the make target that runs P7 is the one the gate knows', () => {
  const mk = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'tools', 'ci', 'ci.mk'), 'utf8');
  assert.match(mk, /^fitness-profiles:.*\n\tgo run \.\/tools\/fitness\/profiles\s*$/m);
});

// 2026-11-29: with main green, one flaky test got a ticket refused, because the success output of two passing
// jobs was read as findings (the re-run printed it again, so it "reproduced").
test('the output of a passing gen-modules and lint-api job is not a finding', () => {
  const passed = recorded('vacuum.txt').replace(/\| ✗ Failed with [^\n]*/, '| ▲ Passed, but with 422 warnings and 249 informs.');
  assert.notEqual(passed, recorded('vacuum.txt'));
  const modules = 'gen-modules: internal/platform/store/owners/owners.gen.tsv is current (105 tables)\n'
    + 'gen-modules: module lists current (11 server modules, 1 agent modules)\n';
  assert.deepEqual([...extractFindings(`${modules}== prescreen: lint-api\n${passed}\n== prescreen: lint-api ok (2s)\n`)], []);
});

test('a failing lint-api keeps its rules, also next to a passing report, and a cut-off report keeps its target', () => {
  const failed = recorded('vacuum.txt');
  const passed = failed.replace(/\| ✗ Failed with [^\n]*/, '| ✓ Passed with a perfect score.');
  for (const text of [`${failed}\n${passed}`, `${passed}\n${failed}`]) {
    assert.deepEqual(extractFindings(text), extractFindings(failed));
  }
  assert.equal(extractFindings(failed).get('lint-api: operation-tags'), 2);
  const cut = `${failed.slice(0, failed.indexOf('| Quality Score'))}\nmake: *** [tools/ci/ci.mk:42: lint-api] Error 1\n`;
  // T-1495: its unrecognised last line is keyed as well, so a changed cut-off reads as new
  assert.equal(extractFindings(cut).get('FAILED lint-api'), 1);
  assert.deepEqual([...extractFindings(cut).keys()].filter((k) => !k.startsWith('FAILED lint-api: ')), ['FAILED lint-api']);
});

test('fitness-group-member keys a file, a document and a directory; fitness-merge-order keys each failed subtest', () => {
  assert.deepEqual([...extractFindings([
    'knowledge/development/architecture/connector-contract.md GM4: WriteKind add_member has no WriteChange arm "add_member" numbered 11',
    'internal/directory/guarded GM3: sample message',
    '  pending   GM3 guarded-v1 (not yet checked, not a pass)',
    'fitness-group-member: 2 violation(s); rules: connector-contract §8.10.8',
  ].join('\n')).keys()], [
    'knowledge/development/architecture/connector-contract.md: GM4: WriteKind add_member has no WriteChange arm "add_member" numbered 11',
    'internal/directory/guarded: GM3: sample message',
  ]);
  const quiet = 'M1: pass - 3 subtest(s)\nM3: pending (pending, not a pass) - no M3 subtest in factory/test/x.test.mjs (T-1706 has not landed)\nM5: pass - 40 Merge commit(s) on first-parent main\nM5: inactive (no factory/state/tickets here: set FACTORY_STATE_DIR) - not a pass\n';
  assert.deepEqual([...extractFindings(quiet)], []);
  const one = extractFindings('M2: fail - failed or skipped: not ok 3 - M2a holds the dependent\n');
  const two = extractFindings('M2: fail - failed or skipped: not ok 4 - M2a holds the dependent | not ok 5 - M2b skips a cycle\n');
  assert.deepEqual([...one.keys()], ['merge-order M2: M2a holds the dependent']);
  assert.deepEqual(newFindings(one, two).map((f) => f.key), ['merge-order M2: M2b skips a cycle'], 'a second broken subtest is new; a renumbered one is not');
  assert.deepEqual(newFindings(two, one), [], 'one of two fixed is not a new finding');
  assert.deepEqual([...extractFindings('M4: fail - no M4 subtest in factory/test/x.test.mjs (stacking has landed: it must exist)\n').keys()],
    ['merge-order M4: no M4 subtest in factory/test/x.test.mjs (stacking has landed: it must exist)']);
});
