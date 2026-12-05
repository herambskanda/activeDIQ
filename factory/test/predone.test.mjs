// The pre-done check: a ticket does not reach `done` until the cheap checks its changed paths can
// affect pass on its branch merged with current main. The factory runs them itself.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runCli } from '../lib/cli.mjs';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { homeBin } from '../lib/homebin.mjs';
import { buildPrompt } from '../lib/prompt.mjs';
import { preDoneSettings, selectChecks } from '../lib/predone.mjs';
import { getEntity, listEntities, updateEntity } from '../lib/store.mjs';
import { advanceTicket, claimTicket, createTicket } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { FACTORY_BIN, commitAll, git, initRepo, makeLiveFactory, ticketInput, useFakeClaude, waitFor } from './helpers.mjs';

// Fails with one finding per `bad-*` file in the tree; passes without any.
const CHECK = `#!/bin/sh
rc=0
for f in src/bad-*; do [ -e "$f" ] && { echo "$f: this file is not allowed"; rc=1; }; done
[ -e src/slow ] && sleep 30
[ -e src/docker ] && { echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"; rc=1; }
[ -e src/clash ] && [ -e src/clash-main ] && { echo "src/clash: clashes with src/clash-main"; rc=1; }
echo ran >> "$RUNS"
exit $rc
`;
// A generated file: gen/list.txt must name every file under src/.
const GEN_CHECK = `#!/bin/sh
[ "$(ls src)" = "$(cat gen/list.txt)" ] || { echo "gen/list.txt: is stale; run gen"; exit 1; }
`;
const GEN = `#!/bin/sh
ls src > gen/list.txt
[ -e src/rogue ] && echo changed >> README.md
exit 0
`;

const CHECKS = [{ name: 'files', argv: ['sh', 'check.sh'], paths: ['src/'], minutes: 1 }];
const GEN_CHECKS = [{ name: 'gen', argv: ['sh', 'gencheck.sh'], paths: ['src/', 'gen/'], minutes: 1, fix: { argv: ['sh', 'gen.sh'], paths: ['gen/'] } }];

async function setup(preDone = {}, { type = 'test' } = {}) {
  const f = makeLiveFactory({
    config: (c) => {
      c.dispatcher.pre_done = { enabled: true, budget_minutes: 1, checks: CHECKS, ...preDone };
    },
  });
  f.runs = path.join(f.root, '..', `${path.basename(f.root)}.runs`);
  initRepo(f.root);
  fs.mkdirSync(path.join(f.root, 'src'));
  fs.mkdirSync(path.join(f.root, 'gen'));
  fs.writeFileSync(path.join(f.root, 'src', 'a'), 'a\n');
  fs.writeFileSync(path.join(f.root, 'gen', 'list.txt'), 'a\n');
  fs.writeFileSync(path.join(f.root, 'check.sh'), CHECK);
  fs.writeFileSync(path.join(f.root, 'gencheck.sh'), GEN_CHECK);
  fs.writeFileSync(path.join(f.root, 'gen.sh'), GEN);
  commitAll(f.root, 'fixture');
  f.ctx.gateExtraEnv = { RUNS: f.runs };
  const t = createTicket(f.ctx, ticketInput({ type, status: 'ready' }), 'project-manager');
  f.id = t.id;
  f.wt = (await ensureWorktree(f.ctx, t.id)).path;
  updateEntity(f.ctx, 'tickets', t.id, (x) => { x.links = { ...x.links, worktree: f.wt }; });
  claimTicket(f.ctx, t.id);
  f.write = (file, text = 'x\n', cwd = f.wt) => {
    fs.mkdirSync(path.dirname(path.join(cwd, file)), { recursive: true });
    fs.writeFileSync(path.join(cwd, file), text);
    commitAll(cwd, `add ${file}`);
  };
  f.ticket = () => getEntity(f.ctx, 'tickets', f.id);
  // test flow: in_progress (owner) -> review (code-reviewer) -> done
  f.toReview = () => advanceTicket(f.ctx, f.id, 'backend-engineer', 'built');
  f.advance = async (env = {}) => {
    const out = [];
    const prior = process.env.RUNS;
    process.env.RUNS = f.runs;
    try {
      const code = await runCli(['ticket', 'advance', f.id, '--by', 'code-reviewer', '--note', 'ok'], {
        out: (s) => out.push(s), err: (s) => out.push(s), env: { FACTORY_HOME: f.home, ...env }, cwd: f.root,
      });
      return { code, text: out.join('\n') };
    } finally {
      if (prior === undefined) delete process.env.RUNS; else process.env.RUNS = prior;
    }
  };
  f.runCount = () => (fs.existsSync(f.runs) ? fs.readFileSync(f.runs, 'utf8').trim().split('\n').length : 0);
  f.end = () => { fs.rmSync(f.runs, { force: true }); f.cleanup(); };
  return f;
}

const withTicket = async (opts, body) => {
  const f = await setup(opts.preDone, opts);
  try { await body(f); } finally { f.end(); }
};

test('settings: off by default, and a bad check is refused', () => {
  assert.equal(preDoneSettings({ dispatcher: {} }).enabled, false);
  assert.throws(() => preDoneSettings({ dispatcher: { pre_done: { enabled: true, checks: [{ name: 'x', argv: [], paths: ['a/'], minutes: 1 }] } } }), /argv/);
  assert.throws(() => preDoneSettings({ dispatcher: { pre_done: { enabled: true, checks: [{ name: 'x', argv: ['a'], paths: [], minutes: 1 }] } } }), /paths/);
  assert.throws(() => preDoneSettings({ dispatcher: { pre_done: { budget_minutes: 0 } } }), /budget_minutes/);
});

test('selectChecks: only checks whose inputs changed; a build file selects all', () => {
  const checks = [{ name: 'go', paths: ['*.go', 'go.mod'] }, { name: 'web', paths: ['web/'] }];
  assert.deepEqual(selectChecks(checks, ['web/src/a.ts']).map((c) => c.name), ['web']);
  assert.deepEqual(selectChecks(checks, ['internal/a.go']).map((c) => c.name), ['go']);
  assert.deepEqual(selectChecks(checks, ['docs/a.md']), []);
  assert.deepEqual(selectChecks(checks, ['tools/ci/ci.mk']).map((c) => c.name), ['go', 'web']);
});

test('a clean branch advances to done and the pass is recorded', () => withTicket({}, async (f) => {
  f.write('src/b');
  f.toReview();
  const r = await f.advance();
  assert.equal(r.code, 0, r.text);
  assert.equal(f.ticket().status, 'done');
  assert.equal(f.ticket().pre_done.state, 'pass');
  assert.equal(f.runCount(), 1);
}));

test('a failing check refuses the advance with the exact finding; the fix lets it through', () => withTicket({}, async (f) => {
  f.write('src/bad-one');
  f.toReview();
  const r = await f.advance();
  assert.equal(r.code, 1);
  assert.match(r.text, /src\/bad-one: this file is not allowed/);
  assert.equal(f.ticket().status, 'review');
  assert.equal(f.ticket().attempts, 0);
  assert.match(f.ticket().notes.at(-1).text, /bad-one/);
  git(f.wt, 'rm', '-q', 'src/bad-one');
  commitAll(f.wt, 'fix');
  assert.equal((await f.advance()).code, 0);
  assert.equal(f.ticket().status, 'done');
}));

test('the branch is judged merged with current main', () => withTicket({}, async (f) => {
  f.write('src/clash');
  f.toReview();
  f.write('src/clash-main', 'x\n', f.root);
  const r = await f.advance();
  assert.equal(r.code, 1);
  assert.match(r.text, /clashes with src\/clash-main/);
}));

test('a conflict with main is reported at once, naming the files, without running checks', () => withTicket({}, async (f) => {
  f.write('src/a', 'branch\n');
  f.toReview();
  f.write('src/a', 'main\n', f.root);
  const r = await f.advance();
  assert.equal(r.code, 1);
  assert.match(r.text, /conflicts with main[\s\S]*src\/a/);
  assert.equal(f.runCount(), 0);
}));

test('what main already shows is not the ticket\'s failure', () => withTicket({}, async (f) => {
  f.write('src/bad-main', 'x\n', f.root);
  f.write('src/b');
  f.toReview();
  const r = await f.advance();
  assert.equal(r.code, 0, r.text);
  assert.match(r.text, /main shows the same/);
}));

test('a check that runs out of time is neither a pass nor a strike', () => withTicket({ preDone: { checks: [{ ...CHECKS[0], minutes: 0.01 }] } }, async (f) => {
  f.write('src/slow');
  f.toReview();
  const r = await f.advance({ FACTORY_RUN_ID: 'R-1' });
  assert.equal(r.code, 3, r.text);
  assert.match(r.text, /INCOMPLETE/);
  assert.equal(f.ticket().status, 'review');
  assert.equal(f.ticket().attempts, 0);
  assert.deepEqual([f.ticket().pre_done.state, f.ticket().pre_done.run, f.ticket().pre_done.count], ['incomplete', 'R-1', 1]);
}));

test('an infrastructure failure is incomplete, not a failure of the ticket', () => withTicket({}, async (f) => {
  f.write('src/docker');
  f.toReview();
  const r = await f.advance();
  assert.equal(r.code, 3, r.text);
  assert.match(r.text, /Cannot connect to the Docker daemon/);
}));

test('a repeated call does not run a finished check again for the same tree', () => withTicket({
  preDone: { checks: [CHECKS[0], { name: 'stuck', argv: ['sh', '-c', 'sleep 30'], paths: ['src/'], minutes: 0.01 }] },
}, async (f) => {
  f.write('src/b');
  f.toReview();
  assert.equal((await f.advance()).code, 3);
  assert.equal((await f.advance()).code, 3);
  assert.equal(f.runCount(), 1);
  assert.equal(f.ticket().pre_done.count, 2);
}));

test('after an unfinished attempt the same main is used, so finished work stays finished', () => withTicket({
  preDone: { checks: [CHECKS[0], { name: 'stuck', argv: ['sh', '-c', 'sleep 30'], paths: ['src/'], minutes: 0.01 }] },
}, async (f) => {
  f.write('src/b');
  f.toReview();
  await f.advance();
  f.write('src/other', 'x\n', f.root);
  await f.advance();
  assert.equal(f.runCount(), 1);
}));

test('the number of checks running at once is bounded; a dead holder frees its slot', () => withTicket({ preDone: { max_concurrent: 1, budget_minutes: 0.02 } }, async (f) => {
  f.write('src/b');
  f.toReview();
  const slots = path.join(f.ctx.stateDir, 'predone', 'slots');
  fs.mkdirSync(slots, { recursive: true });
  fs.writeFileSync(path.join(slots, '0'), String(process.pid));
  const r = await f.advance();
  assert.equal(r.code, 3);
  assert.match(r.text, /no free check slot/);
  assert.equal(f.runCount(), 0);
  fs.writeFileSync(path.join(slots, '0'), '999999999');
  // The tiny budget is there to end the wait above quickly; the checks themselves do not fit in it on a slow disk.
  const config = path.join(f.home, 'config.json');
  const live = JSON.parse(fs.readFileSync(config, 'utf8'));
  live.dispatcher.pre_done.budget_minutes = 1;
  fs.writeFileSync(config, JSON.stringify(live, null, 2));
  const second = await f.advance();
  assert.equal(second.code, 0, second.text);
  assert.deepEqual(fs.readdirSync(slots), []);
}));

test('a stale generated file is regenerated, committed to the branch and checked again', () => withTicket({ preDone: { checks: GEN_CHECKS } }, async (f) => {
  f.write('src/b');
  f.toReview();
  f.write('docs/x', 'x\n', f.root);
  const r = await f.advance();
  assert.equal(r.code, 0, r.text);
  assert.equal(git(f.wt, 'show', 'HEAD:gen/list.txt'), 'a\nb');
  assert.equal(git(f.wt, 'status', '--porcelain'), '');
  assert.equal(git(f.root, 'merge-base', '--is-ancestor', 'main', `factory/${f.id}`), '');
  assert.equal(f.ticket().pre_done.head, git(f.wt, 'rev-parse', 'HEAD'));
  assert.match(r.text, /regenerated/);
}));

test('a fix that touches anything but its generated paths is not applied', () => withTicket({ preDone: { checks: GEN_CHECKS } }, async (f) => {
  f.write('src/rogue');
  f.toReview();
  const head = git(f.wt, 'rev-parse', 'HEAD');
  const r = await f.advance();
  assert.equal(r.code, 1);
  assert.match(r.text, /gen\/list.txt: is stale/);
  assert.equal(git(f.wt, 'rev-parse', 'HEAD'), head);
}));

test('a fix is not applied over uncommitted work in the ticket worktree', () => withTicket({ preDone: { checks: GEN_CHECKS } }, async (f) => {
  f.write('src/b');
  f.toReview();
  fs.writeFileSync(path.join(f.wt, 'gen', 'list.txt'), 'half-done\n');
  const r = await f.advance();
  assert.equal(r.code, 1);
  assert.equal(fs.readFileSync(path.join(f.wt, 'gen', 'list.txt'), 'utf8'), 'half-done\n');
  assert.match(r.text, /uncommitted/);
}));

test('only the advance into done is checked, unless leaving implementation is switched on', () => withTicket({}, async (f) => {
  f.write('src/bad-one');
  const first = await f.advance();
  assert.equal(first.code, 0, first.text);
  assert.equal(f.ticket().status, 'review');
  assert.equal(f.runCount(), 0);
}));

test('on_leaving_implement checks the owner\'s advance too', () => withTicket({ preDone: { on_leaving_implement: true } }, async (f) => {
  f.write('src/bad-one');
  const r = await f.advance();
  assert.equal(r.code, 1);
  assert.equal(f.ticket().status, 'in_progress');
}));

test('a branch that changes nothing a check reads advances without running any', () => withTicket({}, async (f) => {
  f.write('docs/only.md');
  f.toReview();
  assert.equal((await f.advance()).code, 0);
  assert.equal(f.runCount(), 0);
}));

test('switched off, nothing is run', () => withTicket({ preDone: { enabled: false } }, async (f) => {
  f.write('src/bad-one');
  f.toReview();
  assert.equal((await f.advance()).code, 0);
  assert.equal(f.runCount(), 0);
}));

test('a run that ends only because the check could not finish costs no attempt, up to the limit', async () => {
  const f = makeLiveFactory({
    config: (c) => {
      c.dispatcher.persist_seconds = 0;
      c.dispatcher.poll_seconds = 0.05;
      c.dispatcher.pre_done = { enabled: true, free_incomplete_runs: 1, checks: CHECKS };
    },
  });
  const restore = useFakeClaude({ FAKE_CLAUDE_MODE: 'noop' });
  try {
    const t = createTicket(f.ctx, ticketInput({ type: 'docs', status: 'ready' }), 'project-manager');
    const d = new Dispatcher(f.ctx, {
      spawnWorker: (ctx, spec, onExit) => {
        // The worker asked to advance, the check could not finish, and it gave up.
        updateEntity(ctx, 'tickets', spec.ticketId, (x) => { x.pre_done = { state: 'incomplete', run: spec.runId, count: (x.pre_done?.count ?? 0) + 1 }; });
        setImmediate(() => onExit({ code: 0, signal: null }));
        return { child: { pid: 0, on() {}, unref() {} }, pid: 0 };
      },
    });
    const ticket = () => getEntity(f.ctx, 'tickets', t.id);
    const ended = () => listEntities(f.ctx, 'runs').filter((r) => r.status !== 'running').length;
    await waitFor(async () => { await d.tick(); return ended() >= 1; }, { what: 'first run' });
    assert.equal(ticket().attempts, 0);
    await waitFor(async () => { await d.tick(); return ticket().status === 'blocked'; }, { what: 'block at the limit' });
    assert.equal(ticket().escalations ?? 0, 0);
    assert.match(ticket().notes.at(-1).text, /could not finish/);
  } finally {
    restore();
    f.cleanup();
  }
});

test('a worktree\'s `factory ticket advance` is handed to the factory it records in', async () => {
  const f = makeLiveFactory();
  try {
    const home = path.join(f.home, 'bin', 'factory');
    fs.mkdirSync(path.dirname(home), { recursive: true });
    fs.writeFileSync(home, '#!/usr/bin/env node\nconsole.log(`home bin ${process.argv.slice(2).join(" ")} ${process.env.FACTORY_DELEGATED}`);\nprocess.exitCode = 3;\n');
    const env = { FACTORY_HOME: f.home };
    assert.equal(homeBin(['ticket', 'advance', 'T-0001'], env, FACTORY_BIN), fs.realpathSync(home));
    assert.equal(homeBin(['ticket', 'note', 'T-0001'], env, FACTORY_BIN), null);
    assert.equal(homeBin(['ticket', 'advance', 'T-0001'], env, home), null);
    assert.equal(homeBin(['ticket', 'advance', 'T-0001'], { ...env, FACTORY_DELEGATED: '1' }, FACTORY_BIN), null);
    const r = spawnSync(process.execPath, [FACTORY_BIN, 'ticket', 'advance', 'T-0001'], { env: { ...process.env, ...env, FACTORY_DELEGATED: '' }, encoding: 'utf8' });
    assert.deepEqual([r.status, r.stdout.trim()], [3, 'home bin ticket advance T-0001 1']);
  } finally {
    f.cleanup();
  }
});

test('the worker prompt explains the check only when it is on', () => {
  for (const enabled of [true, false]) {
    const f = makeLiveFactory({ config: (c) => { c.dispatcher.pre_done = { enabled }; } });
    try {
      const t = createTicket(f.ctx, ticketInput(), 'project-manager');
      const prompt = buildPrompt(f.ctx, { ticket: t, role: 'backend-engineer', stage: 'in_progress', continuation: false, isolated: true });
      assert.equal(/Bash timeout of 600000/.test(prompt), enabled);
    } finally {
      f.cleanup();
    }
  }
});

// Each check marks itself running and fails when it sees another one running.
const lone = (name, extra = {}) => ({ name, argv: ['sh', '-c', `echo ${name} > "$RUNS.${name}"; sleep 1; n=$(ls "$RUNS".* | wc -l); sleep 0.5; rm "$RUNS.${name}"; echo "peak ${name} $n" >> "$RUNS"`], paths: ['src/'], minutes: 1, ...extra });
const peaks = (f) => fs.readFileSync(f.runs, 'utf8').trim().split('\n').map((l) => Number(l.split(' ')[2]));

test('up to `parallel` checks run at once, and never two that share a lock', async () => {
  for (const [parallel, extra, most] of [[1, {}, 1], [2, {}, 2], [2, { lock: 'web' }, 1]]) {
    await withTicket({ preDone: { parallel, checks: [lone('one', extra), lone('two', extra)] } }, async (f) => {
      f.write('src/b');
      f.toReview();
      assert.equal((await f.advance()).code, 0);
      assert.equal(Math.max(...peaks(f)), most, `parallel ${parallel} ${JSON.stringify(extra)}`);
    });
  }
});

// The first run on main hangs until it is cut off; the run on the branch must not be repeated for the next call.
const SLOW_ON_MAIN = 'echo ran >> "$RUNS"; if [ -e src/b ]; then echo "src/b: not allowed"; exit 1; fi; [ -e "$RUNS.seen" ] || { : > "$RUNS.seen"; sleep 30; }';

test('a slow red check is still judged: its branch result is kept for the call that runs it on main', () => withTicket({
  preDone: { budget_minutes: 5, checks: [{ name: 'slowred', argv: ['sh', '-c', SLOW_ON_MAIN], paths: ['src/'], minutes: 0.1 }] },
}, async (f) => {
  f.write('src/b');
  f.toReview();
  assert.equal((await f.advance()).code, 3);
  const r = await f.advance();
  assert.equal(r.code, 1, r.text);
  assert.match(r.text, /src\/b: not allowed/);
  assert.equal(f.runCount(), 3, 'branch once, main cut off once, main again');
}));

test('scratch trees are named by the slot, so a build cache keyed by path stays warm', () => withTicket({
  preDone: { checks: [{ name: 'where', argv: ['sh', '-c', 'basename "$PWD" >> "$RUNS"'], paths: ['src/'], minutes: 1 }] },
}, async (f) => {
  f.write('src/b');
  f.toReview();
  assert.equal((await f.advance()).code, 0);
  assert.equal(fs.readFileSync(f.runs, 'utf8').trim(), 'cand-slot0');
}));

test('a generated path may be named by its ending', () => withTicket({
  preDone: { checks: [{ ...GEN_CHECKS[0], fix: { ...GEN_CHECKS[0].fix, paths: ['*.txt'] } }] },
}, async (f) => {
  f.write('src/b');
  f.toReview();
  assert.equal((await f.advance()).code, 0);
  assert.equal(git(f.wt, 'show', 'HEAD:gen/list.txt'), 'a\nb');
}));

test('logs and cached results of main older than a week are removed', () => withTicket({}, async (f) => {
  const old = path.join(f.ctx.stateDir, 'predone', 'logs', 'old.log');
  const recent = path.join(path.dirname(old), 'recent.log');
  fs.mkdirSync(path.dirname(old), { recursive: true });
  for (const file of [old, recent]) fs.writeFileSync(file, 'x');
  const then = new Date(Date.now() - 8 * 86_400_000);
  fs.utimesSync(old, then, then);
  f.write('src/b');
  f.toReview();
  assert.equal((await f.advance()).code, 0);
  assert.deepEqual([fs.existsSync(old), fs.existsSync(recent)], [false, true]);
}));

test('its checks wait for the PostgreSQL test slots of the workers, never for those of the merge gate', async () => {
  const f = await setup({ checks: [{ name: 'env', argv: ['sh', '-c', 'echo "pool=[$ACTIVEDIQ_TEST_PG_POOL] max=[$ACTIVEDIQ_TEST_PG_MAX]" >> "$RUNS"'], paths: ['src/'], minutes: 1 }] });
  try {
    f.write('src/b');
    f.toReview();
    const r = await f.advance();
    assert.equal(r.code, 0, r.text);
    assert.match(fs.readFileSync(f.runs, 'utf8'), /^pool=\[\] max=\[\]$/m);
  } finally { f.cleanup(); }
});
