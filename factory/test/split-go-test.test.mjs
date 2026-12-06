// T-2619: `make test-go` runs the slow packages in parts; every test runs exactly once or the run fails.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const script = resolve('factory/bin/split-go-test.py');
const py = (code) => spawnSync('python3', ['-I', '-c', `import importlib.util as u\ns=u.spec_from_file_location('s','${script}');m=u.module_from_spec(s);s.loader.exec_module(m)\n${code}`], { encoding: 'utf8' });

test('exactly_once passes when each listed test started once over the parts', () => {
  const r = py(`print(m.exactly_once('p',['TestA','TestB','TestC'],[{'TestA':1},{'TestB':1,'TestC':1}]))`);
  assert.equal(r.stdout.trim(), '[]', r.stderr);
});

test('exactly_once fails for a test that ran zero times, twice, or that is not listed', () => {
  const r = py(`print('\\n'.join(m.exactly_once('p',['TestA','TestB','TestC'],[{'TestA':1,'TestC':1},{'TestC':1,'TestX':1}])))`);
  assert.match(r.stdout, /EXACTLY-ONCE: p: TestB ran 0 times/);
  assert.match(r.stdout, /EXACTLY-ONCE: p: TestC ran 2 times/);
  assert.match(r.stdout, /EXACTLY-ONCE: p: TestX ran but is not in the package listing/);
});

function fixture(failing) {
  const dir = mkdtempSync(join(tmpdir(), 'splitgo-'));
  mkdirSync(join(dir, 'slow'));
  writeFileSync(join(dir, 'go.mod'), 'module example.com/m\n\ngo 1.21\n');
  const t = ['A', 'B', 'C', 'D', 'E'].map((n) => `func Test${n}(t *testing.T) { t.Run("sub", func(t *testing.T) {${failing && n === 'C' ? ' t.Fatal("boom")' : ''}}) }`).join('\n');
  writeFileSync(join(dir, 'slow', 'slow_test.go'), `package slow\nimport "testing"\n${t}\n`);
  return dir;
}
const gate = (dir) => spawnSync('python3', [script, '--exactly-once', './...'], { cwd: dir, encoding: 'utf8', env: { ...process.env, LIGHT_SPLIT: 'slow', LIGHT_SPLIT_PARTS: '3' } });

test('gate mode: a passing split package runs in 3 parts and prints ok lines', () => {
  const r = gate(fixture(false));
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /example\.com\/m\/slow: 5 tests in 3 parts/);
  assert.doesNotMatch(r.stdout, /EXACTLY-ONCE/);
});

test('gate mode: a failing test prints --- FAIL and the same FAIL <package> line an unsplit run prints', () => {
  const r = gate(fixture(true));
  assert.equal(r.status, 1);
  assert.match(r.stdout, /^--- FAIL: TestC /m);
  assert.match(r.stdout, /^FAIL\s+example\.com\/m\/slow\b/m);
});

test('single tests of other packages run beside the affected packages; no package at all is a pass', () => {
  const dir = fixture(true);
  const run = (...args) => spawnSync('python3', [script, '--exactly-once', ...args], { cwd: dir, encoding: 'utf8' });
  const none = run("--only=", "--only-packages=");
  assert.equal(none.status, 0, none.stdout + none.stderr);
  assert.match(none.stdout, /no package is affected/);
  const one = run('--only=TestA,TestB', '--only-packages=./slow');
  assert.equal(one.status, 0, one.stdout + one.stderr);
  const bad = run('--only=TestC', '--only-packages=./slow');
  assert.equal(bad.status, 1, bad.stdout);
  assert.match(bad.stdout, /^--- FAIL: TestC /m);
});

test('single tests cut off by a time limit are not a pass', () => {
  const dir = fixture(false);
  const r = spawnSync('python3', [script, '--exactly-once', '--only=TestA', '--only-packages=./slow'], { cwd: dir, encoding: 'utf8', env: { ...process.env, LIGHT_MINUTES_GO: '0.000001' } });
  assert.equal(r.status, 124, r.stdout + r.stderr);
  assert.match(r.stdout, /^light-incomplete go .*single tests/m);
});
