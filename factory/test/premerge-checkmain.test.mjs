// A saved result of main cannot convict unchecked (2026-12-02: a truncated one refused two good trains). Before a
// refusal for a cheap, deterministic make target, that target is run on main's own tree; what main also shows is
// excused and the saved result corrected. Go test findings are never excused this way.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { completeBaselineFor, extractFindings, isGoTestFinding, preMergeSettings, runPreMergeGate } from '../lib/premerge.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { commitAll, git, initRepo, makeFactory } from './helpers.mjs';

const read = (n) => fs.readFileSync(path.join(import.meta.dirname, 'fixtures', 'killed-job', n), 'utf8');
const finding = (what) => `internal/a/x.go:10: P1 (ADR-0002 fitness function): ${what}`;
// Each target prints its own file and fails when it is not empty; every run is noted in $RUNS.
const target = (name) => `${name}:\n\t@echo "$$PWD ${name}" >> "$$RUNS"; if [ -s ${name}.txt ]; then cat ${name}.txt; exit 1; fi\n`;
const makefile = (names, extra = '') => `ci: ${names.join(' ')}\n${names.map(target).join('')}${extra}`;

function setup(files, names = ['fitness-x', 'test-go']) {
  const runs = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'runs-')), 'runs.txt');
  process.env.RUNS = runs;
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['make', '-k', 'ci'], timeout_minutes: 5, retry_failed_jobs: true }; } });
  initRepo(f.root);
  const all = { Makefile: makefile(names), ...Object.fromEntries(names.map((n) => [`${n}.txt`, ''])), ...files };
  for (const [file, text] of Object.entries(all)) fs.writeFileSync(path.join(f.root, file), text);
  commitAll(f.root, 'ci fixture');
  const onMain = () => (fs.existsSync(runs) ? fs.readFileSync(runs, 'utf8').split('\n').filter((l) => /\/(base|check)-[^/]* /.test(l)).map((l) => l.split(' ')[1]) : []);
  return { ...f, onMain, reset: () => fs.rmSync(runs, { force: true }), cleanup: () => { f.cleanup(); fs.rmSync(path.dirname(runs), { recursive: true, force: true }); } };
}
async function branch(f, id, files = {}) {
  const wt = await ensureWorktree(f.ctx, id);
  for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(wt.path, file), text);
  fs.writeFileSync(path.join(wt.path, `work-${id}.txt`), 'work\n');
  commitAll(wt.path, `work ${id}`);
  return { id, title: `work ${id}` };
}
const cacheFiles = (f) => {
  const dir = path.join(f.ctx.stateDir, 'premerge');
  return fs.readdirSync(dir).filter((n) => /^baseline-.*\.json$/.test(n)).map((n) => path.join(dir, n));
};
/** Gate one harmless branch so main's result is saved, then rewrite every saved result with `change`. */
async function savedBaseline(f, change) {
  await runPreMergeGate(f.ctx, await branch(f, 'T-9000'));
  for (const file of cacheFiles(f)) {
    const hit = JSON.parse(fs.readFileSync(file, 'utf8'));
    fs.writeFileSync(file, JSON.stringify(change(hit)));
  }
  f.reset();
}
const without = (re) => (hit) => ({ ...hit, findings: hit.findings.filter(([k]) => !re.test(k)) });
const keysSaved = (f) => cacheFiles(f).flatMap((file) => JSON.parse(fs.readFileSync(file, 'utf8')).findings.map(([k]) => k)).join('\n');

const TWO = `${finding('first')}\n${finding('second')}\n`;

test('a finding a truncated saved result lacks, that main shows, does not refuse; the saved result is corrected', async () => {
  const f = setup({ 'fitness-x.txt': TWO });
  try {
    await savedBaseline(f, without(/second/));
    const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9001'));
    assert.equal(v.status, 'pass', `${v.summary} ${v.findings.join('|')}`);
    assert.match(v.summary, /checked fitness-x on main.*saved result was corrected/);
    assert.deepEqual(f.onMain(), ['fitness-x']);
    assert.match(keysSaved(f), /second/);
    f.reset(); // corrected: the next candidate needs no check
    assert.equal((await runPreMergeGate(f.ctx, await branch(f, 'T-9002'))).status, 'pass');
    assert.deepEqual(f.onMain(), []);
  } finally { f.cleanup(); }
});

test('the incident: the truncated 5-finding baseline against the complete result refuses nobody', async () => {
  const text = read('retry.txt');
  const cut = text.indexOf('tools/ci/proof.sh');
  const clean = (s) => s.split('\n').filter((l) => !l.startsWith('make: ***')).join('\n');
  const f = setup({ 'fitness-profiles.txt': clean(text.slice(0, cut)), 'ci-proof.txt': clean(text.slice(cut)) }, ['fitness-profiles', 'ci-proof']);
  try {
    // What the broken run saved: the smaller count of each finding, the two "exists" lines missing.
    await savedBaseline(f, (hit) => ({ ...hit, findings: hit.findings.filter(([k]) => !/ exists, which activates/.test(k)).map(([k]) => [k, 1]) }));
    const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9001'));
    assert.equal(v.status, 'pass', `${v.summary} ${v.findings.join('|')}`);
    const total = (file) => JSON.parse(fs.readFileSync(file, 'utf8')).findings.reduce((n, [, c]) => n + c, 0);
    assert.ok(cacheFiles(f).some((file) => total(file) === 9));
    assert.equal([...extractFindings(text).values()].reduce((a, b) => a + b, 0), 9);
  } finally { f.cleanup(); }
});

test('a saved green result of a main that is red does not refuse', async () => {
  const f = setup({ 'fitness-x.txt': TWO });
  try {
    await savedBaseline(f, (hit) => ({ ...hit, code: 0, findings: [] }));
    const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9001'));
    assert.equal(v.status, 'pass', `${v.summary} ${v.findings.join('|')}`);
  } finally { f.cleanup(); }
});

test('what main does not show still refuses, and so does one copy more than main has', async () => {
  const f = setup({ 'fitness-x.txt': TWO });
  try {
    await savedBaseline(f, without(/second/));
    const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9001', { 'fitness-x.txt': `${TWO}${finding('third')}\n` }));
    assert.equal(v.status, 'blocked', v.summary);
    assert.deepEqual(v.findings.map((l) => /third|second|first/.exec(l)?.[0]), ['third']);
    const more = await runPreMergeGate(f.ctx, await branch(f, 'T-9002', { 'fitness-x.txt': `${TWO}${finding('second')}\n` }));
    assert.equal(more.status, 'blocked', more.summary);
    assert.ok(more.findings.some((l) => l.includes('second')), more.findings.join('|'));
  } finally { f.cleanup(); }
});

test('Go test findings are never excused this way, and test-go is not run on main for it', async () => {
  const goFail = '--- FAIL: TestFlaky (0.1s)\nFAIL\nFAIL\tgithub.com/x/pkg\t0.2s\n';
  const f = setup({ 'fitness-x.txt': `${TWO}${goFail}`, 'test-go.txt': 'internal/b/y.go:3: P2 (ADR-0002 fitness function): from the go job\n' });
  try {
    await savedBaseline(f, without(/second|TestFlaky|from the go job/));
    const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9001'));
    assert.equal(v.status, 'blocked', v.summary);
    assert.ok(v.findings.some((l) => l.includes('TestFlaky')), v.findings.join('|'));
    assert.ok(!v.findings.some((l) => l.includes('second')), v.findings.join('|'));
    assert.ok(v.findings.some((l) => l.includes('from the go job')), 'only what the run targets show is excused');
    assert.deepEqual(f.onMain(), ['fitness-x']);
    assert.doesNotMatch(keysSaved(f), /TestFlaky/);
  } finally { f.cleanup(); }
});

test('isGoTestFinding', () => {
  for (const k of ['FAILED test-go', 'FAIL github.com/x/p', 'FAIL github.com/x/p TestA/pg16', 'FAIL TestA', 'a_test.go: boom', 'panic: boom']) assert.ok(isGoTestFinding(k), k);
  for (const k of ['FAILED fitness-profiles', 'FAILED ci-proof', 'FAIL A4: some agent-host violation', 'internal/a/x.go: P1 (ADR-0002 fitness function): x']) assert.ok(!isGoTestFinding(k), k);
});

test('a check of main that cannot finish is no verdict', async () => {
  const f = setup({ 'fitness-x.txt': TWO });
  try {
    fs.writeFileSync(path.join(f.root, 'Makefile'), makefile(['fitness-x', 'test-go']).replace('if [ -s', () => 'if [ -e "$$RUNS.kill" ]; then case "$$PWD" in */check-*) kill -TERM $$$$;; esac; fi; if [ -s'));
    commitAll(f.root, 'killable');
    await savedBaseline(f, without(/second/));
    fs.writeFileSync(`${process.env.RUNS}.kill`, '');
    await assert.rejects(runPreMergeGate(f.ctx, await branch(f, 'T-9001')), /killed by a signal.*no verdict/s);
  } finally { f.cleanup(); }
});

test('a job held back by a failed one is checked on main too before it refuses', async () => {
  const mk = `ci: fitness-x fitness-late\n${target('fitness-x')}fitness-late: gate-x\n\t@echo "$$PWD fitness-late" >> "$$RUNS"; cat late.txt; exit 1\ngate-x:\n\t@case "$$PWD" in */cand-*) if [ ! -e g.marker ]; then touch g.marker; exit 1; fi;; esac\n`;
  const f = setup({ Makefile: mk, 'fitness-x.txt': '', 'late.txt': `${finding('late')}\n` }, ['fitness-x']);
  try {
    // The first candidate saves main's result; then it loses the held-back job's finding.
    await savedBaseline(f, (hit) => ({ ...hit, code: 2, findings: [['FAILED gate-x', 1]] }));
    const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9001'));
    assert.equal(v.status, 'pass', `${v.summary} ${v.findings.join('|')}`);
    assert.ok(f.onMain().includes('fitness-late'));
  } finally { f.cleanup(); }
});

// ---- T-2618 x main check: the post-merge check may only adopt a result that ran every job on that very tree --------

const adoptable = async (f) => completeBaselineFor(f.ctx, preMergeSettings(f.ctx.config), git(f.root, 'rev-parse', 'main'));

test('a corrected result of a run on this very tree stays complete; one corrected from another tree is not adopted', async () => {
  const f = setup({ 'fitness-x.txt': TWO });
  try {
    await savedBaseline(f, without(/second/));
    await runPreMergeGate(f.ctx, await branch(f, 'T-9001'));
    assert.ok(await adoptable(f), 'same tree: the run was complete and the check only added to it');
    fs.mkdirSync(path.join(f.root, 'knowledge'), { recursive: true });
    fs.writeFileSync(path.join(f.root, 'knowledge', 'note.md'), 'unread by the gate\n');
    commitAll(f.root, 'move main in an unread path');
    for (const file of cacheFiles(f)) fs.writeFileSync(file, JSON.stringify(without(/second/)(JSON.parse(fs.readFileSync(file, 'utf8')))));
    const v = await runPreMergeGate(f.ctx, await branch(f, 'T-9002'));
    assert.match(v.summary, /saved result was corrected/);
    assert.equal(await adoptable(f), null, 'the corrected file is under main\'s tree but only one target ran on it');
  } finally { f.cleanup(); }
});

test('a run of main whose failed job held others back is not complete, so the post-merge check does not adopt it', async () => {
  const f = setup({ 'fitness-x.txt': TWO, Makefile: `ci: after\nafter: fitness-x\n\t@test -e gate.mjs || true\n${target('fitness-x')}` }, ['fitness-x']);
  try {
    await assert.rejects(runPreMergeGate(f.ctx, await branch(f, 'T-9001')), /may never have run/); // `after` can never run
    assert.match(keysSaved(f), /second/, 'main was run and saved');
    assert.equal(await adoptable(f), null);
  } finally { f.cleanup(); }
});

test('a complete red run of main is adopted', async () => {
  const f = setup({ 'fitness-x.txt': TWO });
  try {
    await runPreMergeGate(f.ctx, await branch(f, 'T-9001'));
    assert.deepEqual([...(await adoptable(f)).findings.keys()].filter((k) => /second/.test(k)).length, 1);
  } finally { f.cleanup(); }
});
