// What the full run of main saw the tests open: reads the planner did not know are kept and select tests from then on.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { readTree, inputsFor, planChanges } from '../lib/affected.mjs';
import { learnReads, parseReadLogs, unknownReads } from '../lib/testreads.mjs';
import { readLearned } from '../lib/affectedstate.mjs';
import { commitAll, initRepo, makeFactory } from './helpers.mjs';

const FILES = {
  'go.mod': 'module example.com/m\n\ngo 1.22\n',
  Makefile: 'include tools/ci/ci.mk\n',
  'tools/ci/ci.mk': 'GO_TEST_PKGS ?= ./...\nci: test-go\n\t@echo ok\ntest-go:\n\techo $(GO_TEST_PKGS)\n',
  // The path is put together at run time: nothing in the source names the file.
  'internal/sly/sly_test.go': 'package sly\n\nimport "testing"\n\nfunc TestSly(t *testing.T) {}\n',
  'knowledge/secret.md': 'x\n',
};

test('a read the source does not show is recorded and then selects the package', async () => {
  const repo = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'reads-')));
  initRepo(repo);
  for (const [f, text] of Object.entries(FILES)) { fs.mkdirSync(path.dirname(path.join(repo, f)), { recursive: true }); fs.writeFileSync(path.join(repo, f), text); }
  commitAll(repo, 'fixture');
  const logs = fs.mkdtempSync(path.join(os.tmpdir(), 'readlogs-'));
  fs.writeFileSync(path.join(logs, 'one'), `# cwd ${repo}/internal/sly\n# test log\ngetenv HOME\nopen ../../knowledge/secret.md\nopen sly_test.go\nopen /etc/hosts\nstat ../../go.mod\n`);
  assert.deepEqual([...parseReadLogs(logs, repo).get('internal/sly')].sort(), ['internal/sly/sly_test.go', 'knowledge/secret.md']);
  const tree = await readTree(repo);
  tree.inputs = inputsFor(tree.packages, tree.read, tree.index);
  assert.deepEqual(unknownReads(tree, parseReadLogs(logs, repo)), { 'internal/sly': ['knowledge/secret.md'] });
  const change = [{ status: 'M', path: 'knowledge/secret.md' }];
  assert.deepEqual(planChanges(tree, change, ['make', 'ci']).goPackages, []);
  const f = makeFactory();
  assert.deepEqual(await learnReads(f.ctx, repo, logs), ['internal/sly reads knowledge/secret.md']);
  assert.deepEqual(planChanges(tree, change, ['make', 'ci'], { learned: readLearned(f.ctx) }).goPackages, ['internal/sly']);
  assert.deepEqual(await learnReads(f.ctx, repo, logs), [], 'said once');
});
