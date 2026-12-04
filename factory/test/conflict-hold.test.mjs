// A ticket that conflicts is found with `git merge-tree` before any gate or pre-screen time is spent on it, and only
// that ticket is held or sent back. Sending one back starts a worker, so `pre_merge.conflict_reopen` limits how many
// go back per hour and how many may be open at once (2026-12-02: 69 of 155 waiting tickets conflicted with main).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { preMergeSettings } from '../lib/premerge.mjs';
import { reopenSlots } from '../lib/conflicthold.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { listEntities, readRecentEvents } from '../lib/store.mjs';
import { commitAll, initRepo, makeFactory, ticketInput } from './helpers.mjs';

const GATE = `import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(process.env.TRAIN_LOG, path.basename(process.cwd()) + '\\n');
`;
function setup(pm = {}) {
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'ch-')), 'runs.txt');
  process.env.TRAIN_LOG = log;
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['node', 'gate.mjs'], timeout_minutes: 5, train_size: 4, conflict_reopen: { per_hour: 2, max_open: 3 }, ...pm }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'gate.mjs'), GATE);
  commitAll(f.root, 'ci fixture');
  const runs = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map((l) => l.replace(/-\d+-[0-9a-f]{8}$/, '')) : []);
  return { ...f, runs, cleanup: () => { f.cleanup(); fs.rmSync(path.dirname(log), { recursive: true, force: true }); } };
}
let minute = 0;
let clock = Date.UTC(2026, 10, 1, 10);
async function finished(f, title, files = {}) {
  const t = createTicket(f.ctx, ticketInput({ title, status: 'ready' }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  fs.writeFileSync(path.join(wt.path, `work-${t.id}.txt`), 'work\n');
  for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(wt.path, file), text);
  commitAll(wt.path, `work ${t.id}`);
  const at = clock + (minute++) * 1000;
  f.ctx.now = () => new Date(at);
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  return t;
}
const conflicting = (f, title) => finished(f, title, { 'shared.txt': 'from the branch\n' });
function mainChanges(f) {
  fs.writeFileSync(path.join(f.root, 'shared.txt'), 'from main\n');
  commitAll(f.root, 'main adds shared.txt');
}
const dispatcher = (f) => { const d = new Dispatcher(f.ctx); d.shared = false; return d; };
const pass = async (d) => { await d.mergePass(); await d.gateIdle(); };
const byId = (f) => Object.fromEntries(listEntities(f.ctx, 'tickets').map((t) => [t.id, t]));
const reopened = (f, ts) => ts.filter((t) => byId(f)[t.id].status === 'in_progress').map((t) => t.id);
const events = (f) => readRecentEvents(f.ctx, 300).map((e) => e.text).join('\n');
const at = (f, minutes) => { f.ctx.now = () => new Date(clock + minutes * 60_000); };

test('conflicting tickets are held out of the train at once; only as many as the limit are sent back', async () => {
  const f = setup();
  try {
    const bad = []; for (let i = 0; i < 6; i++) bad.push(await conflicting(f, `conflicts ${i}`));
    const clean = await finished(f, 'clean');
    mainChanges(f); at(f, 1);
    const d = dispatcher(f);
    await pass(d);
    assert.deepEqual(reopened(f, bad), [bad[0].id, bad[1].id], 'two per hour, front of the line first');
    assert.deepEqual(f.runs(), [`cand-${clean.id}`], 'the clean ticket runs; no held ticket takes a run or a slot');
    assert.match(events(f), /4 finished ticket\(s\) conflict with main and are held/);
    await pass(d);
    assert.equal(reopened(f, bad).length, 2, 'the same hour: no more');
    assert.equal(f.runs().length, 1, 'nothing but held tickets: no run');
    at(f, 62);
    await pass(d);
    assert.equal(reopened(f, bad).length, 3, 'an hour later one more: three open at once is the limit');
    for (const t of bad) assert.equal(byId(f)[t.id].gate_failures ?? 0, 0);
  } finally { f.cleanup(); }
});

test('a pre-screen is never spent on a conflicting ticket, reopened or held', async () => {
  const f = setup({ conflict_reopen: { per_hour: 0, max_open: 0 }, prescreen_ahead: true, prescreen_argv: ['node', 'pre.mjs'], prescreen_parallel: 2 });
  try {
    const bad = await conflicting(f, 'clash');
    const clean = await finished(f, 'clean');
    mainChanges(f); at(f, 1);
    const d = dispatcher(f);
    const seen = [];
    d.runGate = async (_c, [t]) => { seen.push(t.id); return { status: 'pass', findings: [], summary: 'ok', members: [t.id], conflicts: [] }; };
    d.gateLanes.push({ ids: ['T-9999'], abort: new AbortController(), run: Promise.resolve() });
    await d.prescreenAhead(preMergeSettings(f.ctx.config)); await d.prescreenIdle();
    assert.deepEqual(seen, [clean.id]);
    assert.equal(byId(f)[bad.id].status, 'done', 'limit 0: held, not reopened');
  } finally { f.cleanup(); }
});

test('two tickets that clash only with each other: one goes in the train, the other is held for a later one, said once', async () => {
  const f = setup();
  try {
    const a = await finished(f, 'a', { 'both.txt': 'a\n' });
    const b = await finished(f, 'b', { 'both.txt': 'b\n' });
    const c = await finished(f, 'c');
    at(f, 1);
    const d = dispatcher(f);
    d.runGate = async (_c, ts) => ({ status: 'conflict', findings: [], summary: 'x', members: [], conflicts: [] , seen: ts.map((t) => t.id) });
    const trains = [];
    const real = d.runGate;
    d.runGate = async (ctx, ts) => { trains.push(ts.map((t) => t.id)); return real(ctx, ts); };
    await pass(d); await pass(d);
    assert.deepEqual(trains[0], [a.id, c.id]);
    assert.equal(byId(f)[b.id].status, 'done');
    assert.equal(events(f).split(`${b.id} clashes with a ticket ahead of it in the forming train`).length - 1, 1);
  } finally { f.cleanup(); }
});

test('a conflict found only by the gate run itself also respects the limit', async () => {
  const f = setup({ conflict_reopen: { per_hour: 0, max_open: 0 }, train_size: 1 });
  try {
    const a = await conflicting(f, 'a');
    mainChanges(f); at(f, 1);
    const d = dispatcher(f);
    await d.gateGroup([a], new AbortController().signal);
    assert.equal(byId(f)[a.id].status, 'done', 'held, not reopened');
  } finally { f.cleanup(); }
});

test('reopenSlots: per hour, open at once, and an old or finished reopen frees its place', () => {
  const now = clock;
  const t = (minsAgo, status) => ({ status, conflict_reopened_at: new Date(now - minsAgo * 60_000).toISOString() });
  const lim = { per_hour: 4, max_open: 3 };
  assert.equal(reopenSlots([], now, lim), 3);
  assert.equal(reopenSlots([t(5, 'in_progress'), t(5, 'review')], now, lim), 1);
  assert.equal(reopenSlots([t(5, 'done'), t(5, 'done'), t(5, 'done'), t(5, 'done')], now, lim), 0, 'four this hour');
  assert.equal(reopenSlots([t(90, 'in_progress'), t(90, 'qa'), t(90, 'ready')], now, lim), 0);
  assert.equal(reopenSlots([t(25 * 60, 'in_progress'), t(90, 'blocked'), t(90, 'done')], now, lim), 3, 'a day old or blocked: no longer counted');
});

test('settings: conflict_reopen is null or two whole numbers', () => {
  const s = (v) => preMergeSettings({ dispatcher: { pre_merge: { argv: ['x'], conflict_reopen: v } } });
  assert.equal(preMergeSettings({ dispatcher: {} }).conflict_reopen, null);
  assert.doesNotThrow(() => s({ per_hour: 4, max_open: 6 }));
  for (const bad of [true, {}, { per_hour: -1, max_open: 2 }, { per_hour: 1.5, max_open: 2 }]) assert.throws(() => s(bad), /conflict_reopen/);
});
