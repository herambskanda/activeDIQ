// `pre_merge.screened_only`: a train holds only tickets with a pre-screen pass. Screening also runs while the gate is
// idle, a pass is checked again when main changes something the ticket depends on, and the line cannot stall: a held
// ticket never counts as screened, and when nothing passes for long enough one ticket goes to the full gate alone.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { execFileSync } from 'node:child_process';
import { extractFindings, preMergeSettings } from '../lib/premerge.mjs';
import { parseDepends, passBroken } from '../lib/passcheck.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { readRecentEvents, updateEntity } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory, REAL_FACTORY, ticketInput } from './helpers.mjs';

const GATE = `import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(process.env.TRAIN_LOG, path.basename(process.cwd()) + '\\n');
`;
// The pre-screen stand-in: says what it depends on; a file \`fail-*\` fails it, \`broken-*\` makes it unable to judge.
const PRE = `import fs from 'node:fs';
const names = fs.readdirSync('.');
console.log('light-depends affected lib');
console.log('light-depends changed lib');
if (names.some((n) => n.startsWith('broken-'))) process.kill(process.pid, 'SIGKILL');
if (names.some((n) => n.startsWith('fail-'))) { console.error('internal/x/x.go:5: P1 (ADR-0002 fitness function): bad'); process.exit(1); }
`;
const ON = { screened_only: { unscreened_after_minutes: 60, retries: 1, retry_minutes: 30 }, prescreen_idle: true, prescreen_recheck: 'affected', prescreen_ahead: true, prescreen_argv: ['node', 'pre.mjs'], prescreen_parallel: 2, train_prescreened_max: 6 };
function setup(pm = {}) {
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'so-')), 'runs.txt');
  process.env.TRAIN_LOG = log;
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['node', 'gate.mjs'], timeout_minutes: 5, ...ON, ...pm }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'gate.mjs'), GATE);
  fs.writeFileSync(path.join(f.root, 'pre.mjs'), PRE);
  commitAll(f.root, 'ci fixture');
  const runs = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map((l) => l.replace(/-\d+-[0-9a-f]{8}$/, '')) : []);
  return { ...f, runs, cleanup: () => { f.cleanup(); fs.rmSync(path.dirname(log), { recursive: true, force: true }); } };
}
const T0 = Date.UTC(2026, 10, 1, 10);
let minute = 0;
async function finished(f, title, files = {}) {
  const t = createTicket(f.ctx, ticketInput({ title, status: 'ready' }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  fs.writeFileSync(path.join(wt.path, `work-${t.id}.txt`), 'work\n');
  for (const [file, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(wt.path, file)), { recursive: true }); fs.writeFileSync(path.join(wt.path, file), text); }
  commitAll(wt.path, `work ${t.id}`);
  const when = T0 + (minute++) * 1000;
  f.ctx.now = () => new Date(when);
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  return t;
}
const at = (f, minutes) => { f.ctx.now = () => new Date(T0 + minutes * 60_000); };
const dispatcher = (f) => { const d = new Dispatcher(f.ctx); d.shared = false; return d; };
const pass = async (d) => { await d.mergePass(); await d.gateIdle(); await d.prescreenIdle(); };
const events = (f) => readRecentEvents(f.ctx, 300).map((e) => e.text).join('\n');
const gateRuns = (f) => f.runs();
const mainCommit = (f, file, text = 'x\n') => { fs.mkdirSync(path.dirname(path.join(f.root, file)), { recursive: true }); fs.writeFileSync(path.join(f.root, file), text); commitAll(f.root, `main changes ${file}`); };

test('nothing screened: the idle gate screens instead of running, says so once, then trains only what passed', async () => {
  const f = setup();
  try {
    const a = await finished(f, 'a'); const bad = await finished(f, 'bad', { 'fail-1': 'x' }); const c = await finished(f, 'c');
    at(f, 1);
    const d = dispatcher(f);
    await d.mergePass(); await d.mergePass(); await d.prescreenIdle();
    assert.deepEqual(gateRuns(f), [], 'no full run on unscreened tickets');
    assert.equal(events(f).split('no finished ticket in line holds a pre-screen pass').length - 1, 1, 'said once while it lasts');
    for (let i = 0; i < 3; i++) await pass(d);
    assert.equal(gateRuns(f).length >= 1, true);
    assert.ok(gateRuns(f).every((r) => !r.includes(bad.id)), 'the failing ticket never reached the gate');
    assert.deepEqual(d.prescreenPass.has(bad.id), false);
    assert.ok(gateRuns(f).join(' ').includes(a.id) && gateRuns(f).join(' ').includes(c.id));
  } finally { f.cleanup(); }
});

test('a held or retrying ticket never counts as screened (2026-11-29)', async () => {
  const f = setup({ prescreen_idle: false });
  try {
    const held = await finished(f, 'held'); const other = await finished(f, 'other');
    at(f, 1);
    const d = dispatcher(f);
    d.runGate = async () => ({ status: 'pass', findings: [], summary: 'ok', members: [], conflicts: [] });
    const heads = git(f.root, 'rev-parse', `refs/heads/factory/${held.id}`);
    d.prescreenPass.set(held.id, heads.trim());
    d.passMeta.set(held.id, { sha: heads.trim(), main: git(f.root, 'rev-parse', 'main').trim(), files: [], depends: [] });
    d.gateRetryAt.set(held.id, T0 + 10 * 3_600_000);
    await d.mergePass(); await d.gateIdle();
    assert.match(events(f), /no finished ticket in line holds a pre-screen pass/);
    at(f, 1 + 61);
    const trains = [];
    d.runGate = async (_c, ts) => { trains.push(ts.map((t) => t.id)); return { status: 'conflict', findings: [], summary: 'x', members: [], conflicts: [] }; };
    await d.mergePass(); await d.gateIdle();
    assert.deepEqual(trains, [[other.id]], 'after the wait the front ticket that may run goes alone');
    assert.match(events(f), new RegExp(`no pre-screen pass for 60 minutes: ${other.id} goes to the full gate alone`));
  } finally { f.cleanup(); }
});

test('a ticket the pre-screen cannot judge is retried once, then may go to the full gate alone at once', async () => {
  const f = setup();
  try {
    const a = await finished(f, 'a', { 'broken-1': 'x' });
    at(f, 1);
    const d = dispatcher(f);
    await pass(d);
    assert.equal(d.prescreened.has(a.id), true);
    await pass(d);
    assert.deepEqual(gateRuns(f), [], 'waits the retry time');
    at(f, 40);
    await pass(d); // second try
    await pass(d);
    assert.deepEqual(gateRuns(f), [`cand-${a.id}`]);
    assert.match(events(f), /the pre-screen could not judge/);
  } finally { f.cleanup(); }
});

test('a ticket the pre-screen gave up on is not starved by a line that keeps passing: after the wait it goes alone', async () => {
  const f = setup({ prescreen_idle: false });
  try {
    const stuck = await finished(f, 'stuck'); const ok = await finished(f, 'ok');
    at(f, 1);
    const d = dispatcher(f);
    const sha = (t) => git(f.root, 'rev-parse', `refs/heads/factory/${t.id}`).trim();
    d.noVerdict.set(stuck.id, { sha: sha(stuck), count: 5, retryAt: null });
    d.prescreenPass.set(ok.id, sha(ok));
    d.passMeta.set(ok.id, { sha: sha(ok), main: git(f.root, 'rev-parse', 'main').trim(), files: [], depends: [] });
    const trains = [];
    d.runGate = async (_c, ts) => { trains.push(ts.map((t) => t.id)); return { status: 'conflict', findings: [], summary: 'x', members: [], conflicts: [] }; };
    await d.mergePass(); await d.gateIdle();
    at(f, 62);
    await d.mergePass(); await d.gateIdle();
    assert.deepEqual(trains, [[ok.id], [stuck.id]]);
  } finally { f.cleanup(); }
});

test('a gate-first ticket does not wait for the pre-screen', async () => {
  const f = setup({ prescreen_idle: false });
  try {
    const a = await finished(f, 'a'); const fix = await finished(f, 'fix');
    updateEntity(f.ctx, 'tickets', fix.id, (t) => { t.tags = ['gate-first']; });
    at(f, 1);
    await pass(dispatcher(f));
    assert.deepEqual(gateRuns(f), [`cand-${fix.id}`]);
    assert.ok(a);
  } finally { f.cleanup(); }
});

test('a pass is checked again when main changes something the ticket depends on, and only then', async () => {
  const f = setup({ prescreen_idle: false });
  try {
    const a = await finished(f, 'a', { 'app/a.txt': 'a\n' });
    at(f, 1);
    const d = dispatcher(f);
    d.gateLanes.push({ ids: ['T-9999'], abort: new AbortController(), run: Promise.resolve() });
    await d.prescreenAhead(preMergeSettings(f.ctx.config)); await d.prescreenIdle();
    assert.equal(await d.passedPrescreen(a), true);
    mainCommit(f, 'elsewhere/z.txt'); mainCommit(f, 'knowledge/n.md');
    assert.equal(await d.passedPrescreen(a), true, 'unrelated changes leave the pass');
    const reloaded = dispatcher(f);
    assert.equal(await reloaded.passedPrescreen(a), true, 'saved with what it depends on');
    mainCommit(f, 'lib/dep.txt');
    assert.equal(await reloaded.passedPrescreen(a), false);
    assert.equal(reloaded.prescreened.has(a.id), false, 'it is screened again');
    assert.match(events(f), new RegExp(`${a.id}: its pre-screen pass no longer holds, main changed lib/dep.txt`));
  } finally { f.cleanup(); }
});

test('passBroken and parseDepends', () => {
  const m = { files: ['internal/a/x.go'], depends: ['internal/b'] };
  assert.equal(passBroken(['internal/c/y.go', 'knowledge/x.md', 'docs/z.md'], m), null);
  assert.equal(passBroken(['internal/a/other.go'], m), 'internal/a/other.go');
  assert.equal(passBroken(['internal/b/y.go'], m), 'internal/b/y.go');
  assert.equal(passBroken(['internal/b/testdata/q.json'], m), 'internal/b/testdata/q.json');
  assert.equal(passBroken(['go.sum'], m), 'go.sum');
  assert.equal(passBroken(['tools/ci/ci.mk'], { files: [], depends: [] }), 'tools/ci/ci.mk');
  assert.equal(passBroken(['web/src/q.ts'], { files: ['web/src/a.ts'], depends: [] }), 'web/src/q.ts');
  assert.equal(passBroken(['internal/c/y.go'], { files: [], depends: null }), 'internal/c/y.go', 'unknown dependencies: any code change');
  assert.equal(passBroken(['knowledge/x.md'], { files: [], depends: null }), null);
  const log = 'x\nlight-depends affected internal/a internal/b\nlight-depends changed internal/a\n';
  assert.deepEqual(parseDepends(log, 'affected'), ['internal/a', 'internal/b']);
  assert.deepEqual(parseDepends(log, 'changed'), ['internal/a']);
  assert.deepEqual(parseDepends('light-depends affected\n', 'affected'), []);
  assert.equal(parseDepends('light-depends affected ALL\n', 'affected'), null);
  assert.equal(parseDepends('nothing', 'affected'), null);
});

test('settings', () => {
  const s = (v) => preMergeSettings({ dispatcher: { pre_merge: { argv: ['x'], ...v } } });
  assert.equal(s({}).screened_only, null);
  assert.equal(s({}).prescreen_idle, false);
  assert.equal(s({}).prescreen_recheck, null);
  for (const bad of [{ screened_only: true }, { screened_only: { unscreened_after_minutes: -1, retries: 1, retry_minutes: 1 } }, { prescreen_idle: 'yes' }, { prescreen_recheck: 'all' }]) {
    assert.throws(() => s(bad), /screened_only|prescreen_idle|prescreen_recheck/);
  }
});

test('affected-packages.py --depends lists what a pass depends on, in lines the gate does not read as findings', async () => {
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'dep-'));
  const f = makeFactory();
  try {
    initRepo(f.root);
    const r = f.root;
    // a imports base; top imports a; unrelated stands alone.
    fs.writeFileSync(path.join(bin, 'go'), `#!/bin/sh\nfor p in base: a:m/base top:m/a unrelated:; do n=\${p%%:*}; echo "m/$n|$PWD/$n|\${p#*:}||"; done\n`, { mode: 0o755 });
    for (const n of ['base', 'a', 'top', 'unrelated']) { fs.mkdirSync(path.join(r, n)); fs.writeFileSync(path.join(r, n, 'x.go'), 'package x\n'); }
    commitAll(r, 'packages');
    const base = git(r, 'rev-parse', 'HEAD').trim();
    fs.writeFileSync(path.join(r, 'a', 'y.go'), 'package x\n'); commitAll(r, 'change a');
    const out = execFileSync('python3', [path.join(REAL_FACTORY, 'bin', 'affected-packages.py'), '--depends', base], { cwd: r, encoding: 'utf8', env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } });
    assert.deepEqual(parseDepends(out, 'affected'), ['a', 'base', 'top']);
    assert.deepEqual(parseDepends(out, 'changed'), ['a', 'base']);
    assert.equal(extractFindings(out).size, 0);
  } finally { f.cleanup(); fs.rmSync(bin, { recursive: true, force: true }); }
});
