// T-1783: agent-memory indexes merge with the union driver, so two tickets that each append an index line
// do not conflict in a merge train. Runs real git over a scratch repo that carries this repo's .gitattributes.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const INDEX = '.claude/agent-memory/directory-engineer/MEMORY.md';
const g = (cwd, ...args) => execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });

function scratch() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'memunion-'));
  g(dir, 'init', '-q', '-b', 'main');
  fs.copyFileSync(path.join(REPO, '.gitattributes'), path.join(dir, '.gitattributes'));
  fs.mkdirSync(path.dirname(path.join(dir, INDEX)), { recursive: true });
  fs.writeFileSync(path.join(dir, INDEX), '- [a](a.md) — first\n- [b](b.md) — second\n');
  g(dir, 'add', '-A');
  g(dir, 'commit', '-qm', 'base');
  return dir;
}

function edit(dir, branch, fn) {
  g(dir, 'checkout', '-q', '-b', branch, 'main');
  const file = path.join(dir, INDEX);
  fs.writeFileSync(file, fn(fs.readFileSync(file, 'utf8')));
  g(dir, 'commit', '-qam', branch);
}

test('two branches that each append an index line merge without conflict and keep both', () => {
  const dir = scratch();
  edit(dir, 'one', (t) => t + '- [c](c.md) — T-1: lesson c\n');
  edit(dir, 'two', (t) => t + '- [d](d.md) — T-2: lesson d\n');
  g(dir, 'checkout', '-q', 'main');
  g(dir, 'merge', '-q', '--no-ff', '-m', 'one', 'one');
  g(dir, 'merge', '-q', '--no-ff', '-m', 'two', 'two');
  const text = fs.readFileSync(path.join(dir, INDEX), 'utf8');
  for (const line of ['first', 'second', 'lesson c', 'lesson d']) assert.match(text, new RegExp(line));
});

test('a file edited on one side only merges exactly like a normal merge', () => {
  const dir = scratch();
  edit(dir, 'one', (t) => t + '- [c](c.md) — T-1: lesson c\n');
  g(dir, 'checkout', '-q', 'main');
  g(dir, 'merge', '-q', '--no-ff', '-m', 'one', 'one');
  assert.equal(fs.readFileSync(path.join(dir, INDEX), 'utf8'), '- [a](a.md) — first\n- [b](b.md) — second\n- [c](c.md) — T-1: lesson c\n');
});

test('the union driver is limited to the memory indexes: source files still conflict', () => {
  const dir = scratch();
  const src = path.join(dir, 'x.go');
  fs.writeFileSync(src, 'a\n'); g(dir, 'add', '-A'); g(dir, 'commit', '-qm', 'x');
  for (const [b, v] of [['one', 'one\n'], ['two', 'two\n']]) {
    g(dir, 'checkout', '-q', '-b', b, 'main'); fs.writeFileSync(src, v); g(dir, 'commit', '-qam', b);
  }
  g(dir, 'checkout', '-q', 'one');
  assert.throws(() => g(dir, 'merge', '-q', 'two'));
});
