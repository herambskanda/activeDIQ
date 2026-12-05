// A failing make target is blamed by what it reads (`pre_merge.culprit_target_scopes`): the one member that changed
// such a path is ejected early and alone. A failure no member can have caused refuses and splits nobody: the tickets are
// held with no strike and it is reported.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { preMergeSettings } from '../lib/premerge.mjs';
import { scopeTriage } from '../lib/culprit.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { listEntities, readRecentEvents } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

const SCOPES = { 'lint-web': ['web/'], 'lint-go': ['*.go', 'go.mod'], 'lab-test-windows-unit': ['lab/'] };
const members = (...files) => files.map((f, i) => ({ id: `T-000${i + 1}`, files: f }));
const none = () => new Set();

test('scopeTriage: the one member in a failing target\'s scope is a likely culprit', () => {
  const r = scopeTriage(['FAILED lint-web'], members(['internal/a.go'], ['web/src/x.ts']), SCOPES, none);
  assert.deepEqual([...r.likely], [['T-0002', ['FAILED lint-web']]]);
  assert.deepEqual(r.impossible, []);
});

test('scopeTriage: nobody in scope = impossible, with the lines that target printed', () => {
  const out = (t) => (t === 'lint-web' ? new Set(['web/src/x.ts: prettier: not formatted', 'vite oddity']) : new Set());
  const r = scopeTriage(['FAILED lint-web', 'vite oddity', 'web/src/x.ts: prettier: not formatted', 'light-filter/early-stop: x'], members(['internal/a.go'], ['docs/b.md']), SCOPES, out);
  assert.deepEqual(r.rest, []);
  assert.equal(r.impossible.length, 3);
});

test('scopeTriage: nothing is impossible when a member changed a build file, the target has no scope, or a finding names a member file', () => {
  assert.deepEqual(scopeTriage(['FAILED lint-web'], members(['tools/ci/ci.mk']), SCOPES, none).impossible, []);
  assert.deepEqual(scopeTriage(['FAILED fitness-x'], members(['web/a.ts']), SCOPES, none).rest, ['FAILED fitness-x']);
  const r = scopeTriage(['FAILED lint-web', 'internal/a.go:3: odd'], members(['internal/a.go']), SCOPES, (t) => new Set(['internal/a.go: odd']));
  assert.deepEqual(r.rest, ['internal/a.go:3: odd']);
});

test('scopeTriage: two members in scope: nobody is singled out; the prescreen roll-up follows its parts', () => {
  const r = scopeTriage(['FAILED lint-go'], members(['a.go'], ['b.go']), SCOPES, none);
  assert.equal(r.likely.size, 0);
  assert.deepEqual(r.rest, ['FAILED lint-go']);
  assert.deepEqual(scopeTriage(['FAILED lint-go', 'FAILED prescreen'], members(['web/a.ts']), SCOPES, none).rest, []);
  assert.deepEqual(scopeTriage(['FAILED prescreen'], members(['web/a.ts']), SCOPES, none).rest, ['FAILED prescreen']);
});

test('scopeTriage: the stand-in line of a job that printed nothing recognised goes where its FAILED target goes (T-1495)', () => {
  const lines = ['FAILED lint-web', 'FAILED lint-web: something odd'];
  assert.deepEqual(scopeTriage(lines, members(['internal/a.go'], ['docs/b.md']), SCOPES, none), { impossible: lines, rest: [], likely: new Map() });
  assert.deepEqual([...scopeTriage(lines, members(['internal/a.go'], ['web/src/x.ts']), SCOPES, none).likely], [['T-0002', lines]]);
});

// The check: lint-web fails when the tree holds web/bad (a ticket's), or always when \$ALWAYS is set. It names no file.
const CHECK = `import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(process.env.RUN_LOG, 'check ' + path.basename(process.cwd()) + '\\n');
if (fs.existsSync('web/bad') || (process.env.ALWAYS && !path.basename(process.cwd()).startsWith('base-'))) { console.log('something odd'); console.log('make: *** [tools/ci/ci.mk:62: lint-web] Error 1'); process.exit(2); }
`;
const GATE = `import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(process.env.RUN_LOG, 'full ' + path.basename(process.cwd()) + '\\n');
`;
function setup(pm = {}) {
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'cs-')), 'runs.txt');
  process.env.RUN_LOG = log;
  delete process.env.ALWAYS;
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['node', 'gate.mjs'], timeout_minutes: 5, train_size: 1, train_prescreened_max: 6, culprit_split: true, train_check_argv: ['node', 'check.mjs'], culprit_target_scopes: SCOPES, unattributed_hold_minutes: 120, max_gate_failures: 3, ...pm }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'gate.mjs'), GATE);
  fs.writeFileSync(path.join(f.root, 'check.mjs'), CHECK);
  commitAll(f.root, 'ci fixture');
  const runs = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map((l) => l.replace(/-\d+-[0-9a-f]{8}$/, '')).filter((l) => !/ base-/.test(l)) : []);
  return { ...f, runs, cleanup: () => { delete process.env.ALWAYS; f.cleanup(); fs.rmSync(path.dirname(log), { recursive: true, force: true }); } };
}
let minute = 0;
const T0 = Date.UTC(2026, 10, 1, 10);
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
async function line(f, ...files) {
  const ts = [];
  for (const x of files) ts.push(await finished(f, `t${ts.length}`, x));
  const d = new Dispatcher(f.ctx); d.shared = false;
  for (const t of ts) d.prescreenPass.set(t.id, git(f.root, 'rev-parse', `refs/heads/factory/${t.id}`).trim());
  f.ctx.now = () => new Date(T0 + 3_600_000);
  return { d, ts };
}
const pass = async (d) => { await d.mergePass(); await d.gateIdle(); };
const get = (f, t) => listEntities(f.ctx, 'tickets').find((x) => x.id === t.id);
const events = (f) => readRecentEvents(f.ctx, 200).map((x) => x.text).join('\n');
const dirOf = (ts) => `cand-${ts.length > 1 ? 'train-' : ''}${ts.map((t) => t.id).join('+')}`;

test('a failing target that names no file: the one ticket that changed what it reads is ejected alone, no halving', async () => {
  const f = setup();
  try {
    const { d, ts } = await line(f, { 'a.txt': 'a' }, { 'web/bad': 'x' }, { 'c.txt': 'c' }, { 'e.txt': 'e' });
    await pass(d);
    const [a, bad, c, e] = ts;
    assert.deepEqual(f.runs(), [`check ${dirOf(ts)}`, `check ${dirOf([a, c, e])}`, `full ${dirOf([a, c, e])}`, `check ${dirOf([bad])}`]);
    assert.equal(get(f, bad).status, 'in_progress');
    assert.equal(get(f, bad).gate_failures, 1);
    assert.ok([a, c, e].every((t) => !(get(f, t).gate_failures > 0)));
  } finally { f.cleanup(); }
});

test('a failure no member can have caused: no halving, no strike, no full run; held and reported once, tried again later', async () => {
  const f = setup();
  try {
    const { d, ts } = await line(f, { 'a.txt': 'a' }, { 'b.txt': 'b' });
    process.env.ALWAYS = '1';
    await pass(d);
    assert.deepEqual(f.runs(), [`check ${dirOf(ts)}`]);
    assert.ok(ts.every((t) => get(f, t).status === 'done' && !(get(f, t).gate_failures > 0)));
    assert.equal(d.screenedSize, 4, 'not counted against the batch size');
    assert.match(events(f), /no ticket in this run can have caused .*lint-web.*held, with no strike/);
    assert.equal(listEntities(f.ctx, 'actions').length, 1);
    await pass(d);
    assert.equal(f.runs().length, 1, 'held');
    f.ctx.now = () => new Date(T0 + 3_600_000 + 121 * 60_000);
    await pass(d);
    assert.equal(f.runs().length, 2);
    assert.equal(listEntities(f.ctx, 'actions').length, 1, 'the same finding files one action');
  } finally { f.cleanup(); }
});

test('a single ticket that cannot have caused the failure takes no strike either, from the full gate or the pre-screen', async () => {
  const f = setup({ prescreen_ahead: true, prescreen_argv: ['node', 'check.mjs'] });
  try {
    const { d, ts: [a] } = await line(f, { 'a.txt': 'a' });
    process.env.ALWAYS = '1';
    fs.writeFileSync(path.join(f.root, 'gate.mjs'), CHECK.replace("'check '", "'full '")); commitAll(f.root, 'the gate runs the same check');
    await pass(d);
    assert.equal(get(f, a).status, 'done');
    assert.equal(get(f, a).gate_failures ?? 0, 0);
    d.prescreenPass.clear(); d.prescreened.clear(); d.gateRetryAt.clear();
    d.gateLanes.push({ ids: ['T-9999'], abort: new AbortController(), run: Promise.resolve() });
    await d.prescreenAhead(preMergeSettings(f.ctx.config)); await d.prescreenIdle();
    assert.equal(get(f, a).status, 'done', 'not reopened by the pre-screen');
    assert.equal(get(f, a).prescreen_failures ?? 0, 0);
  } finally { f.cleanup(); }
});

test('settings', () => {
  const s = (v) => preMergeSettings({ dispatcher: { pre_merge: { argv: ['x'], ...v } } });
  assert.equal(s({}).culprit_target_scopes, null);
  for (const bad of [{ culprit_target_scopes: ['web/'] }, { culprit_target_scopes: { 'lint-web': 'web/' } }, { unattributed_hold_minutes: -1 }]) assert.throws(() => s(bad), /culprit_target_scopes|unattributed_hold_minutes/);
});
