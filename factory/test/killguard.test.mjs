// 2026-12-02: a worker's `pkill` ended a job inside a running merge gate (the gate's processes have the same names as a
// worker's own). The PreToolUse guard lets a worker stop only processes of its own run.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { REAL_FACTORY } from './helpers.mjs';

const GUARD = path.resolve(REAL_FACTORY, '..', '.claude', 'hooks', 'guard.mjs');
const RUN = 'R-killguard-test';

function guard(command, { worker = true } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'killguard-'));
  fs.mkdirSync(path.join(root, 'factory', 'state'), { recursive: true });
  const env = { ...process.env, FACTORY_HOME: path.join(root, 'factory') };
  for (const k of ['FACTORY_TICKET', 'FACTORY_RUN_ID', 'FACTORY_ROLE']) delete env[k];
  if (worker) Object.assign(env, { FACTORY_TICKET: 'T-9999', FACTORY_RUN_ID: RUN, FACTORY_ROLE: 'backend-engineer' });
  try {
    return spawnSync(process.execPath, [GUARD], { input: JSON.stringify({ tool_name: 'Bash', tool_input: { command }, cwd: root }), env, encoding: 'utf8' });
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
}
const blocked = (command) => { const r = guard(command); assert.equal(r.status, 2, `should be blocked: ${command}\n${r.stderr}`); return r.stderr; };
const allowed = (command, opts) => { const r = guard(command, opts); assert.equal(r.status, 0, `should be allowed: ${command}\n${r.stderr}`); };

/** A sleeping process of this test, with or without the worker's run in its environment. */
async function sleeper(run, body) {
  const env = { ...process.env };
  delete env.FACTORY_RUN_ID;
  if (run) env.FACTORY_RUN_ID = run;
  const child = spawn('sleep', ['60'], { env, stdio: 'ignore', detached: true });
  try { await new Promise((r) => child.once('spawn', r)); await body(child.pid); } finally { child.kill('SIGKILL'); }
}

test('a worker may not use pkill, killall or other kill-by-name, however it is written', () => {
  for (const c of [
    'pkill -f fitness-profiles', 'killall make', '/usr/bin/pkill go', 'cd x && pkill -f "go test"', 'true; sudo pkill make', 'timeout 5 killall go',
    'bash -c "pkill -f make"', "sh -c 'killall make'", 'eval "pkill make"', 'FOO=1 pkill make', 'if true; then pkill make; fi', 'x=$(pkill make)',
    'find /tmp -name p -exec pkill make \;', 'pgrep -f make | xargs kill', 'pgrep make | xargs -r kill -9', 'fuser -k 4747/tcp',
    'bash <<EOF\npkill make\nEOF', 'echo a\npkill make',
  ]) assert.match(blocked(c), /processes (it|you) (did not start|started)/, c);
});

test('a worker may not kill by a target the guard cannot check', () => {
  for (const c of ['kill $(pgrep -f make)', 'kill -9 `pidof make`', 'kill "$PID"', 'kill -9 -1', 'kill -TERM -- -1', 'kill 1']) blocked(c);
});

test('a numeric pid or group is allowed only when that process belongs to the worker\'s run', async () => {
  await sleeper(RUN, (mine) => { allowed(`kill ${mine}`); allowed(`kill -9 ${mine} 2>/dev/null || true`); allowed(`kill -TERM -- -${mine}`); });
  for (const other of [null, 'R-another-run']) {
    await sleeper(other, (pid) => {
      blocked(`kill ${pid}`); blocked(`kill -9 ${pid}`); blocked(`kill -s TERM ${pid}`); blocked(`kill -TERM -- -${pid}`);
      allowed(`kill -0 ${pid} && echo alive`);
    });
  }
});

test('the usual ways to stop what the command itself started stay open, and mentions of the words are not commands', () => {
  for (const c of [
    'sleep 5 & kill $!', 'server & PID=$!; curl x; kill "$PID" 2>/dev/null', 'sleep 5 & kill %1', 'kill -l', 'docker kill abc',
    'grep -rn pkill factory/', 'echo "do not pkill make"', 'git commit -m "block pkill and killall; kill 1"', 'rg "kill -9" . # pkill',
    "cat > notes.md <<'EOF'\npkill make\nEOF", 'docker exec c1 pkill smbd',
    "git commit -m \"$(cat <<'EOF'\nfix: the worker's run, 1) and 2) it's\npkill make\nEOF\n)\"",
  ]) allowed(c);
});

test('interactive sessions are not limited', () => {
  allowed('pkill -f something', { worker: false });
});
