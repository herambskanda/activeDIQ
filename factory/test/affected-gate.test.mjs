// The gate with `pre_merge.affected_only` (ADR-0012 amendment A1): only the selected jobs run on the merge result, a red
// one is compared with what main shows for the same jobs, and nothing a partial run saves stands for a full run.
import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { completeBaselineFor, preMergeSettings, runPreMergeGate } from '../lib/premerge.mjs';
import { writeAffectedState } from '../lib/affectedstate.mjs';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { commitAll, git, initRepo, makeFactory } from './helpers.mjs';

// Each job prints the lines of `<job>.txt` and fails when there are any; it records the tree it ran in.
const MAKEFILE = `ci: lint unit extra test-go
\t@echo "make ci: passed"
lint unit extra:
\t@echo "$@ $$(basename "$$PWD")" >> "$(RAN)"
\t@if [ -s $@.txt ]; then cat $@.txt >&2; false; fi
test-go:
\t@echo "test-go pkgs=[$(GO_TEST_PKGS)] only=[$(GO_TEST_ONLY)] in=[$(GO_TEST_ONLY_PKGS)] $$(basename "$$PWD")" >> "$(RAN)"
\t@if [ -s test-go.txt ]; then cat test-go.txt; false; fi
`;
const finding = (job, msg) => `internal/${job}/x.go:3: P1 (ADR-0002 fitness function): ${msg}\n`;

function setup({ main = {}, jobs = ['lint', 'unit'], vars = [] } = {}) {
  const f = makeFactory({
    config: (c) => {
      c.dispatcher.pre_merge = { enabled: true, argv: ['make', '-k', 'ci'], timeout_minutes: 5, affected_only: { train_minutes: 30 } };
      c.dispatcher.post_merge_verify = { enabled: true };
    },
  });
  initRepo(f.root);
  // The jobs note what they ran in a file inside the fixture's git directory, so no worktree sees it.
  const file = path.join(f.root, '.git', 'ran.txt');
  fs.writeFileSync(path.join(f.root, 'Makefile'), `RAN := ${file}\n${MAKEFILE}`);
  fs.writeFileSync(path.join(f.root, 'go.mod'), 'module example.com/m\n\ngo 1.22\n');
  fs.mkdirSync(path.join(f.root, 'internal/low'), { recursive: true });
  fs.writeFileSync(path.join(f.root, 'internal/low/low_test.go'), 'package low\n');
  for (const [job, text] of Object.entries(main)) fs.writeFileSync(path.join(f.root, `${job}.txt`), text);
  commitAll(f.root, 'ci fixture');
  f.ctx.planAffected = async ({ argv }) => ({
    full: false, jobs, skipped: [], goPackages: [], goOnly: {}, why: {}, reasons: [], minutes: { total: 1, go: 0 },
    argv: [...argv.slice(0, -1), ...vars, ...jobs],
  });
  const lines = () => (fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim().split('\n') : []);
  const ran = { lines, jobs: (kind, from = 0) => lines().slice(from).filter((l) => l.split(' ').at(-1).startsWith(kind)).map((l) => l.split(' ')[0]) };
  return { f, ran };
}

async function branch(f, id, files) {
  const wt = await ensureWorktree(f.ctx, id);
  for (const [name, text] of Object.entries({ [`work-${id}.txt`]: 'x\n', ...files })) {
    fs.mkdirSync(path.dirname(path.join(wt.path, name)), { recursive: true });
    fs.writeFileSync(path.join(wt.path, name), text);
  }
  commitAll(wt.path, `work ${id}`);
  return { id, title: id };
}
const head = (f) => git(f.root, 'rev-parse', 'main').trim();

describe('a partial gate', () => {
  test('runs only the selected jobs, and its saved result never stands for a full run of the tree', async () => {
    const { f, ran } = setup();
    const ticket = await branch(f, 'T-0001', {});
    const verdict = await runPreMergeGate(f.ctx, ticket);
    assert.equal(verdict.status, 'pass', verdict.summary);
    assert.deepEqual(ran.jobs('cand'), ['lint', 'unit']);
    assert.deepEqual(verdict.affected.jobs, ['lint', 'unit']);
    assert.match(verdict.summary, /affected-only gate/);
    // Land exactly the tree that was judged: no run of the full command has seen it.
    git(f.root, 'merge', '--no-ff', '-m', 'm', 'factory/T-0001');
    assert.equal(await completeBaselineFor(f.ctx, preMergeSettings(f.ctx.config), head(f)), null);
    const saved = fs.readdirSync(path.join(f.ctx.stateDir, 'premerge')).filter((n) => n.startsWith('baseline-tree-'));
    assert.equal(saved.length, 1);
    assert.equal(JSON.parse(fs.readFileSync(path.join(f.ctx.stateDir, 'premerge', saved[0]), 'utf8')).partial, true);
  });

  test('a failure main has too is excused after running main on the failed job only', async () => {
    const { f, ran } = setup({ main: { lint: finding('a', 'old') } });
    const verdict = await runPreMergeGate(f.ctx, await branch(f, 'T-0001', {}));
    assert.equal(verdict.status, 'pass', verdict.summary);
    assert.deepEqual(ran.jobs('base'), ['lint']);
  });

  test('a line that names the scratch tree, printed ahead of a nested make failure, is still its failed job\'s', async () => {
    const { f, ran } = setup({ main: { lint: finding('a', 'old') } });
    const makefile = fs.readFileSync(path.join(f.root, 'Makefile'), 'utf8').replace('lint unit extra:', 'unit extra:');
    // `lint` prints its findings with the tree's absolute path, then fails in a make of its own.
    const recipe = [
      'lint:',
      '\t@echo "$@ $$(basename "$$PWD")" >> "$(RAN)"',
      '\t@sed "s|^|$(CURDIR)/|" lint.txt >&2; $(MAKE) --no-print-directory inner',
      'inner:',
      '\t@false',
      '',
    ].join('\n');
    fs.writeFileSync(path.join(f.root, 'Makefile'), makefile + recipe);
    commitAll(f.root, 'a lint that calls make');
    const ticket = await branch(f, 'T-0001', { 'lint.txt': finding('a', 'old') + finding('b', 'new') });
    const verdict = await runPreMergeGate(f.ctx, ticket);
    assert.equal(verdict.status, 'blocked', verdict.summary);
    assert.deepEqual(ran.jobs('base'), ['lint'], 'main runs the failed job only, once');
  });

  test('a new finding refuses', async () => {
    const { f, ran } = setup({ main: { lint: finding('a', 'old') } });
    const verdict = await runPreMergeGate(f.ctx, await branch(f, 'T-0001', { 'unit.txt': finding('b', 'new') }));
    assert.equal(verdict.status, 'blocked', verdict.summary);
    assert.ok(verdict.findings.some((l) => l.includes('new')), verdict.findings.join('\n'));
    assert.ok(!verdict.findings.some((l) => l.includes('old')), verdict.findings.join('\n'));
    assert.deepEqual(ran.jobs('base'), ['lint', 'unit']);
  });

  test('a saved full run of main stands in: main is not run again', async () => {
    const { f, ran } = setup({ main: { lint: finding('a', 'old') } });
    f.ctx.config.dispatcher.pre_merge.affected_only = null;
    // A full gate of a ticket saves main's own full result as the baseline.
    assert.equal((await runPreMergeGate(f.ctx, await branch(f, 'T-0001', {}))).status, 'pass');
    f.ctx.config.dispatcher.pre_merge.affected_only = { train_minutes: 30 };
    const before = ran.lines().length;
    const verdict = await runPreMergeGate(f.ctx, await branch(f, 'T-0002', {}));
    assert.equal(verdict.status, 'pass', verdict.summary);
    assert.deepEqual(ran.jobs('cand', before), ['lint', 'unit']);
    assert.deepEqual(ran.jobs('base', before), []);
  });

  test('of failed Go tests, main runs only those', async () => {
    const out = '--- FAIL: TestX (0.00s)\nFAIL\texample.com/m/internal/low\t0.100s\n';
    const { f, ran } = setup({ jobs: ['test-go'], vars: ['GO_TEST_PKGS=./internal/low ./internal/other', 'GO_TEST_ONLY=', 'GO_TEST_ONLY_PKGS='], main: { 'test-go': out } });
    const verdict = await runPreMergeGate(f.ctx, await branch(f, 'T-0001', {}));
    assert.equal(verdict.status, 'pass', verdict.summary);
    const base = ran.lines().filter((l) => l.split(' ').at(-1).startsWith('base'));
    assert.equal(base.length, 1, ran.lines().join('\n'));
    assert.match(base[0], /pkgs=\[\] only=\[TestX\] in=\[\.\/internal\/low\]/);
  });
});

describe('when the full command runs instead', () => {
  const full = ['lint', 'unit', 'extra', 'test-go'];
  test('the full run of main is red or cannot finish', async () => {
    const { f, ran } = setup();
    writeAffectedState(f.ctx, { fallback: { reason: 'main is red' } });
    const verdict = await runPreMergeGate(f.ctx, await branch(f, 'T-0001', {}));
    assert.equal(verdict.status, 'pass', verdict.summary);
    assert.deepEqual(ran.jobs('cand'), full);
    assert.match(verdict.summary, /full gate: main is red/);
  });
  test('the state file is unreadable', async () => {
    const { f, ran } = setup();
    fs.mkdirSync(f.ctx.stateDir, { recursive: true });
    fs.writeFileSync(path.join(f.ctx.stateDir, 'affected-gate.json'), '{');
    await runPreMergeGate(f.ctx, await branch(f, 'T-0001', {}));
    assert.deepEqual(ran.jobs('cand'), full);
  });
  test('the planner fails', async () => {
    const { f, ran } = setup();
    f.ctx.planAffected = async () => { throw new Error('go list broke'); };
    const verdict = await runPreMergeGate(f.ctx, await branch(f, 'T-0001', {}));
    assert.deepEqual(ran.jobs('cand'), full);
    assert.match(verdict.summary, /could not be worked out \(go list broke\)/);
  });
  test('a caller that names its own command gets it whole', async () => {
    const { f, ran } = setup();
    await runPreMergeGate(f.ctx, await branch(f, 'T-0001', {}), { argv: ['make', '-k', 'ci'] });
    assert.deepEqual(ran.jobs('cand'), full);
  });
  test('affected_only needs the full run of main', () => {
    assert.throws(() => preMergeSettings({ dispatcher: { pre_merge: { affected_only: { train_minutes: 30 } } } }), /post_merge_verify/);
  });
});

describe('forming a train', () => {
  test('the dispatcher gates the tickets the picker names, and the usual train when it cannot', async () => {
    const { f } = setup();
    await branch(f, 'T-0001', {});
    await branch(f, 'T-0002', {});
    const dispatcher = new Dispatcher(f.ctx);
    const tickets = [{ id: 'T-0001', type: 'build' }, { id: 'T-0002', type: 'build' }];
    const settings = preMergeSettings(f.ctx.config);
    let asked;
    dispatcher.formTrain = async (q) => { asked = q; return { ids: ['T-0001'], minutes: 7, full: false }; };
    const picked = await dispatcher.pickAffectedTrain(tickets, () => false, settings);
    assert.deepEqual([...picked.ids], ['T-0001']);
    assert.deepEqual(asked.candidates.map((c) => c.id), ['T-0001', 'T-0002']);
    assert.deepEqual(asked.candidates[0].changes, [{ status: 'A', path: 'work-T-0001.txt' }]);
    dispatcher.formTrain = async () => { throw new Error('no'); };
    assert.equal(await dispatcher.pickAffectedTrain(tickets, () => false, settings), null);
    writeAffectedState(f.ctx, { fallback: { reason: 'red' } });
    assert.equal(await dispatcher.pickAffectedTrain(tickets, () => false, settings), null);
  });
});
