// The gate reads ESLint's and tsc's own messages, not only `FAILED lint-web`: the culprit finder can then name the ticket,
// and a new lint error stays visible while `main` already fails the same target.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { extractFindings, runPreMergeGate } from '../lib/premerge.mjs';
import { planDrop } from '../lib/culprit.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { commitAll, git, initRepo, makeFactory } from './helpers.mjs';

const ROOT = '/tmp/cand-train-x';
const LOG = [
  'npm --prefix web run --silent lint',
  '',
  `${ROOT}/web/src/modules/reports/index.ts`,
  '  15:14  error    ADM-007: user-visible text belongs in the catalogue (src/app/i18n)  i18n/no-literal-text',
  '  20:1   warning  Unexpected console statement  no-console',
  '  31:7   error    \'x\' is assigned a value but never used  @typescript-eslint/no-unused-vars',
  '',
  `${ROOT}/web/src/app/broken.tsx`,
  '   1:5  error  Parsing error: Unexpected token',
  '',
  '✖ 3 problems (3 errors, 1 warning)',
  '',
  'src/modules/users/list.tsx(12,3): error TS2322: Type \'string\' is not assignable to type \'number\'.',
  `    ${ROOT}/web/src/quoted/inside-another-tools-output.ts`,
  '      1:1  error  quoted by a proof  some/rule',
  'make: *** [tools/ci/ci.mk:64: lint-web] Error 1',
].join('\n');

test('ESLint errors and tsc errors become findings that name the file, without line numbers or warnings', () => {
  assert.deepEqual([...extractFindings(LOG, [ROOT]).keys()], [
    'web/src/modules/reports/index.ts: eslint i18n/no-literal-text: ADM-007: user-visible text belongs in the catalogue (src/app/i18n)',
    "web/src/modules/reports/index.ts: eslint @typescript-eslint/no-unused-vars: 'x' is assigned a value but never used",
    'web/src/app/broken.tsx: eslint: Parsing error: Unexpected token',
    "web/src/modules/users/list.tsx: TS2322: Type 'string' is not assignable to type 'number'.",
    'FAILED lint-web',
  ]);
  const moved = LOG.replace('15:14', '99:2').replace('(12,3)', '(80,9)');
  assert.deepEqual([...extractFindings(moved, [ROOT]).keys()], [...extractFindings(LOG, [ROOT]).keys()], 'a moved line is the same finding');
});

test('the culprit finder refuses just the ticket that changed the linted file and re-tests the rest', () => {
  const found = [...extractFindings(`${ROOT}/web/src/a.ts\n  1:1  error  bad  some/rule\n\nmake: *** [ci.mk:1: lint-web] Error 1\n`, [ROOT]).keys()];
  const plan = planDrop(found, [{ id: 'T-1', files: ['web/src/a.ts'] }, { id: 'T-2', files: ['web/src/b.ts'] }, { id: 'T-3', files: ['x.go'] }]);
  assert.deepEqual([...plan.drop.keys()], ['T-1']);
  assert.deepEqual(plan.keep, ['T-2', 'T-3']);
});

// A fake lint target: prints, for every file under web/src named bad-*, the two lines ESLint would print.
const MAKEFILE = 'ci: lint-web\nlint-web:\n\t@bad=0; for f in $(CURDIR)/web/src/bad-*; do [ -e "$$f" ] || continue; printf "%s\\n  1:1  error  broken text  some/rule\\n\\n" "$$f"; bad=1; done; exit $$bad\n';

test('a result of main saved the old way is not reused when main failed lint-web: its own error is not blamed on the branch', async () => {
  const argv = ['make', '-k', 'ci'];
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv, timeout_minutes: 5 }; } });
  try {
    initRepo(f.root);
    fs.writeFileSync(path.join(f.root, 'Makefile'), MAKEFILE);
    fs.mkdirSync(path.join(f.root, 'web', 'src'), { recursive: true });
    fs.writeFileSync(path.join(f.root, 'web', 'src', 'bad-on-main.ts'), 'x\n');
    commitAll(f.root, 'main already fails lint');
    const tree = git(f.root, 'rev-parse', 'main^{tree}').trim();
    const tag = crypto.createHash('sha256').update(JSON.stringify(argv)).digest('hex').slice(0, 10);
    const dir = path.join(f.ctx.stateDir, 'premerge');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, `baseline-tree-${tree.slice(0, 12)}-${tag}.json`), JSON.stringify({ code: 2, findings: [['FAILED lint-web', 1]], log: 'old', tree, from: 'old' }));
    const wt = await ensureWorktree(f.ctx, 'T-9001');
    fs.writeFileSync(path.join(wt.path, 'web', 'src', 'bad-from-branch.ts'), 'x\n');
    commitAll(wt.path, 'work T-9001');
    const v = await runPreMergeGate(f.ctx, { id: 'T-9001', title: 'work' });
    assert.equal(v.status, 'blocked', v.summary);
    assert.deepEqual(v.findings, ['web/src/bad-from-branch.ts: eslint some/rule: broken text'], 'only the branch\'s own error is new');
  } finally { f.cleanup(); }
});

test('Prettier warnings inside the check become findings that name the file; other [warn] lines do not', () => {
  const log = [
    '[warn] tools/some/other.txt',
    'Checking formatting...',
    '[\x1b[33mwarn\x1b[39m] e2e/live-reports.spec.ts',
    '[warn] src/app/shell.tsx',
    '[warn] Code style issues found in 2 files. Run Prettier with --write to fix.',
    '[warn] src/after/the-block.ts',
    'make: *** [tools/ci/ci.mk:65: lint-web] Error 1',
  ].join('\n');
  const keys = [...extractFindings(log, []).keys()];
  assert.deepEqual(keys.filter((k) => k.includes('prettier')), ['web/e2e/live-reports.spec.ts: prettier: not formatted', 'web/src/app/shell.tsx: prettier: not formatted']);
  assert.ok(!keys.some((k) => /other\.txt|the-block/.test(k) && k.includes('prettier')));
  assert.deepEqual([...planDrop(keys, [{ id: 'T-1', files: ['web/src/app/shell.tsx', 'web/e2e/live-reports.spec.ts'] }, { id: 'T-2', files: ['internal/a.go'] }]).drop.keys()], ['T-1']);
});
