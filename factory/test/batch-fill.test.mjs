// Bigger batches of known-good tickets: the first size is set by `train_prescreened_start`, and an idle gate waits a
// bounded time for screening to fill a batch (`train_fill`) instead of spending a whole run on one ticket.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { preMergeSettings } from '../lib/premerge.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { readRecentEvents } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

const GATE = `import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(process.env.TRAIN_LOG, path.basename(process.cwd()) + '\\n');
`;
function setup(pm = {}) {
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bf-')), 'runs.txt');
  process.env.TRAIN_LOG = log;
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['node', 'gate.mjs'], timeout_minutes: 5, prescreen_ahead: true, prescreen_idle: true, prescreen_argv: ['node', '-e', ''], prescreen_parallel: 1,
    screened_only: { unscreened_after_minutes: 600, retries: 1, retry_minutes: 30 }, train_prescreened_max: 8, train_prescreened_start: 5, train_fill: { min: 3, wait_minutes: 30 }, ...pm }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'gate.mjs'), GATE);
  commitAll(f.root, 'ci fixture');
  const runs = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map((l) => l.replace(/-\d+-[0-9a-f]{8}$/, '')) : []);
  return { ...f, runs, cleanup: () => { f.cleanup(); fs.rmSync(path.dirname(log), { recursive: true, force: true }); } };
}
const T0 = Date.UTC(2026, 10, 1, 10);
let minute = 0;
async function finished(f, title) {
  const t = createTicket(f.ctx, ticketInput({ title, status: 'ready' }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  fs.writeFileSync(path.join(wt.path, `work-${t.id}.txt`), 'work\n');
  commitAll(wt.path, `work ${t.id}`);
  const when = T0 + (minute++) * 1000;
  f.ctx.now = () => new Date(when);
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  return t;
}
const at = (f, m) => { f.ctx.now = () => new Date(T0 + m * 60_000); };
const screen = (f, d, ...ts) => ts.forEach((t) => { const s = git(f.root, 'rev-parse', `refs/heads/factory/${t.id}`).trim(); d.prescreenPass.set(t.id, s); d.prescreened.set(t.id, s); });
const dispatcher = (f) => { const d = new Dispatcher(f.ctx); d.shared = false; d.runGate = d.runGate.bind(d); return d; };
const trainOf = (ts) => `cand-train-${ts.map((t) => t.id).join('+')}`;

test('the first screened train takes train_prescreened_start tickets', async () => {
  const f = setup();
  try {
    const ts = []; for (const n of 'abcdefg') ts.push(await finished(f, n));
    const d = dispatcher(f); screen(f, d, ...ts); at(f, 1);
    await d.mergePass(); await d.gateIdle();
    assert.equal(f.runs()[0], trainOf(ts.slice(0, 5)));
    assert.equal(d.screenedSize, 6);
  } finally { f.cleanup(); }
});

test('a short batch waits for screening to fill it, and goes as it is after the wait', async () => {
  const f = setup();
  try {
    const a = await finished(f, 'a'); const b = await finished(f, 'b'); const c = await finished(f, 'c');
    const d = dispatcher(f); screen(f, d, a); at(f, 1);
    let release;
    const blocked = new Promise((r) => { release = r; });
    d.runGate = async (_c, ts, o) => { if (o.argv) { await blocked; return { status: 'conflict', findings: [], summary: 'x', members: [], conflicts: [] }; } f.ran.push(ts.map((t) => t.id)); return { status: 'conflict', findings: [], summary: 'x', members: [], conflicts: [] }; };
    f.ran = [];
    await d.mergePass(); await d.gateIdle();
    assert.deepEqual(f.ran, [], 'one screened ticket, two to screen: the gate waits');
    assert.equal(d.prescreenRuns.size, 1, 'and screening runs');
    assert.match(readRecentEvents(f.ctx, 50).map((e) => e.text).join('\n'), /waits up to 30 minutes for screening to fill the batch/);
    at(f, 32);
    await d.mergePass(); await d.gateIdle();
    assert.deepEqual(f.ran, [[a.id]]);
    release(); await d.prescreenIdle();
    assert.ok(b && c);
  } finally { f.cleanup(); }
});

test('no wait when nothing is left that screening could add', async () => {
  const f = setup();
  try {
    const a = await finished(f, 'a'); const b = await finished(f, 'b');
    const d = dispatcher(f); screen(f, d, a, b); at(f, 1);
    await d.mergePass(); await d.gateIdle();
    assert.deepEqual(f.runs(), [trainOf([a, b])]);
  } finally { f.cleanup(); }
});

test('settings', () => {
  const s = (v) => preMergeSettings({ dispatcher: { pre_merge: { argv: ['x'], ...v } } });
  assert.equal(s({}).train_prescreened_start, 4);
  assert.equal(s({}).train_fill, null);
  for (const bad of [{ train_prescreened_start: 1 }, { train_fill: { min: 0, wait_minutes: 1 } }, { train_fill: true }]) assert.throws(() => s(bad), /train_prescreened_start|train_fill/);
});
