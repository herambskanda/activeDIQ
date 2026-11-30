import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { consolidateFragments, sharedMemoryWriteReason } from '../lib/memoryfragments.mjs';
import { REAL_FACTORY, makeLiveFactory } from './helpers.mjs';

const GUARD = path.resolve(REAL_FACTORY, '..', '.claude', 'hooks', 'guard.mjs');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'memfrag-'));

test('sharedMemoryWriteReason blocks MEMORY.md, allows fragments and non-workers', () => {
  assert.match(sharedMemoryWriteReason('.claude/agent-memory/directory-engineer/MEMORY.md', 'T-1'), /fragments\/T-1\.md/);
  assert.equal(sharedMemoryWriteReason('.claude/agent-memory/directory-engineer/fragments/T-1.md', 'T-1'), null);
  assert.equal(sharedMemoryWriteReason('.claude/agent-memory/directory-engineer/MEMORY.md', null), null);
  assert.equal(sharedMemoryWriteReason('knowledge/memory/lessons.md', 'T-1'), null);
});

test('guard hook: a code-ticket worker is blocked from MEMORY.md (failing case) but may write its fragment (passing case)', () => {
  const root = tmp();
  fs.mkdirSync(path.join(root, 'factory', 'state'), { recursive: true });
  const wt = path.join(root, 'wt');
  fs.mkdirSync(wt);
  const run = (file) => spawnSync('node', [GUARD], {
    input: JSON.stringify({ tool_name: 'Write', tool_input: { file_path: path.join(wt, file), content: 'x' }, cwd: wt, agent_type: 'directory-engineer' }),
    env: { ...process.env, FACTORY_TICKET: 'T-9999', FACTORY_ROLE: 'directory-engineer', FACTORY_HOME: path.join(root, 'factory') },
    encoding: 'utf8',
  });
  const bad = run('.claude/agent-memory/directory-engineer/MEMORY.md');
  assert.equal(bad.status, 2, bad.stderr);
  assert.match(bad.stderr, /fragments\/T-9999\.md/);
  assert.equal(run('.claude/agent-memory/directory-engineer/fragments/T-9999.md').status, 0);
});

test('two tickets of one role never touch MEMORY.md, and consolidation folds both in on main', () => {
  const root = tmp();
  const dir = path.join(root, '.claude/agent-memory/qa-verifier');
  fs.mkdirSync(path.join(dir, 'fragments'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'MEMORY.md'), '# QA\n- old\n');
  fs.writeFileSync(path.join(dir, 'fragments/T-1.md'), '- lesson one\n');
  fs.writeFileSync(path.join(dir, 'fragments/T-2.md'), '- lesson two\n');
  const dry = consolidateFragments(root, { dryRun: true, date: '2026-11-05' });
  assert.equal(dry[0].fragments.length, 2);
  assert.equal(fs.readFileSync(path.join(dir, 'MEMORY.md'), 'utf8'), '# QA\n- old\n');
  const res = consolidateFragments(root, { date: '2026-11-05' });
  assert.equal(res[0].overLimit, false);
  const mem = fs.readFileSync(path.join(dir, 'MEMORY.md'), 'utf8');
  assert.match(mem, /## T-1 \(2026-11-05\)\n- lesson one/);
  assert.match(mem, /## T-2 .*\n- lesson two/);
  assert.equal(fs.existsSync(path.join(dir, 'fragments')), false);
  assert.deepEqual(consolidateFragments(root), []);
});

test('consolidation reports roles pushed over 60 lines', () => {
  const root = tmp();
  const dir = path.join(root, '.claude/agent-memory/x');
  fs.mkdirSync(path.join(dir, 'fragments'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'MEMORY.md'), Array(58).fill('- a').join('\n') + '\n');
  fs.writeFileSync(path.join(dir, 'fragments/T-3.md'), '- b\n- c\n');
  assert.equal(consolidateFragments(root)[0].overLimit, true);
});

test('CLI: `factory memory consolidate` is a registered command and folds fragments (fails with "unknown command" if unregistered)', async () => {
  const { runCli } = await import('../lib/cli.mjs');
  const { root, home } = makeLiveFactory();
  const dir = path.join(root, '.claude/agent-memory/qa-verifier');
  fs.mkdirSync(path.join(dir, 'fragments'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'MEMORY.md'), '# QA\n- old\n');
  fs.writeFileSync(path.join(dir, 'fragments', 'T-1.md'), '- learned one\n');
  const out = [];
  const err = [];
  const io = { out: (s) => out.push(s), err: (s) => err.push(s), env: { FACTORY_HOME: home }, cwd: root };
  assert.equal(await runCli(['memory', 'consolidate', '--dry-run'], io), 0, err.join('\n'));
  assert.match(out.join('\n'), /qa-verifier: folded 1 fragment/);
  assert.ok(fs.existsSync(path.join(dir, 'fragments', 'T-1.md')), 'dry run keeps fragments');
  assert.equal(await runCli(['memory', 'consolidate'], io), 0, err.join('\n'));
  assert.match(fs.readFileSync(path.join(dir, 'MEMORY.md'), 'utf8'), /learned one/);
});
