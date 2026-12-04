// Merge plan 5.5: with pre_merge.train_prescreened_max set, a train is built only from tickets that passed the
// pre-screen on their current branch commit; the size grows with clean trains and halves after a refused one.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { preMergeSettings } from '../lib/premerge.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { listEntities, readRecentEvents } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

const GATE = `import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(process.env.TRAIN_LOG, path.basename(process.cwd()) + '\\n');
const bad = fs.readdirSync('.').some((n) => /^violation-/.test(n));
if (bad) console.error('internal/x/x.go:5: P1 (ADR-0002 fitness function): bad');
process.exit(bad ? 1 : 0);
`;
function setup(pm = {}) {
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'tps-')), 'runs.txt');
  process.env.TRAIN_LOG = log;
  const f = makeFactory({ config: (c) => { c.dispatcher.pre_merge = { enabled: true, argv: ['node', 'gate.mjs'], timeout_minutes: 5, train_size: 1, ...pm }; } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'gate.mjs'), GATE);
  commitAll(f.root, 'ci fixture');
  const runs = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map((l) => l.replace(/-\d+-[0-9a-f]{8}$/, '')) : []);
  return { ...f, runs, cleanup: () => { f.cleanup(); fs.rmSync(path.dirname(log), { recursive: true, force: true }); } };
}
let minute = 0;
async function finished(f, title, files = {}) {
  const t = createTicket(f.ctx, ticketInput({ title, status: 'ready' }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  fs.writeFileSync(path.join(wt.path, `work-${t.id}.txt`), 'work\n');
  for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(wt.path, file), text);
  commitAll(wt.path, `work ${t.id}`);
  f.ctx.now = () => new Date(Date.UTC(2026, 10, 1, 10, minute++));
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  return t;
}
const dispatcher = (f) => { const d = new Dispatcher(f.ctx); d.shared = false; return d; };
const sha = (f, t) => git(f.root, 'rev-parse', `refs/heads/factory/${t.id}`).trim();
const screen = (f, d, ...ts) => ts.forEach((t) => d.prescreenPass.set(t.id, sha(f, t)));
const pass = async (d) => { await d.mergePass(); await d.gateIdle(); };

test('a train takes only tickets that passed the pre-screen; the others wait and go on their own later', async () => {
  const f = setup({ train_prescreened_max: 6 });
  try {
    const a = await finished(f, 'a'); const b = await finished(f, 'b'); const c = await finished(f, 'c'); const e = await finished(f, 'e');
    const d = dispatcher(f);
    screen(f, d, b, c, e); // a is first in line but was not screened
    await pass(d);
    assert.deepEqual(f.runs(), [`cand-train-${b.id}+${c.id}+${e.id}`], 'one run for the three screened tickets, a is left out');
    await pass(d);
    assert.equal(f.runs().at(-1), `cand-${a.id}`, 'with nothing screened left, a goes alone as before');
  } finally { f.cleanup(); }
});

test('the train is capped at the current screened size, starting at 4', async () => {
  const f = setup({ train_prescreened_max: 6 });
  try {
    const ts = []; for (const n of 'abcdef') ts.push(await finished(f, n));
    const d = dispatcher(f); screen(f, d, ...ts);
    await pass(d);
    assert.equal(f.runs()[0], `cand-train-${ts.slice(0, 4).map((t) => t.id).join('+')}`);
    assert.equal(d.screenedSize, 5, 'a clean train of four grows the next one');
  } finally { f.cleanup(); }
});

test('a pass recorded for an older branch commit no longer counts', async () => {
  const f = setup({ train_prescreened_max: 6 });
  try {
    const a = await finished(f, 'a'); const b = await finished(f, 'b');
    const d = dispatcher(f); screen(f, d, a, b);
    const wt = path.join(f.ctx.root, '..'); // a worker adds a commit to a's branch
    const w = (await ensureWorktree(f.ctx, a.id)).path;
    fs.writeFileSync(path.join(w, 'more.txt'), 'x\n'); commitAll(w, 'more');
    assert.equal(await d.passedPrescreen(a), false);
    assert.equal(await d.passedPrescreen(b), true);
    assert.ok(wt);
  } finally { f.cleanup(); }
});

test('a refused train of screened tickets halves the next size, and the culprit is found as before', async () => {
  const f = setup({ train_prescreened_max: 6 });
  try {
    const a = await finished(f, 'a'); const b = await finished(f, 'b', { 'violation-1.txt': 'x' });
    const c = await finished(f, 'c'); const e = await finished(f, 'e');
    const d = dispatcher(f); screen(f, d, a, b, c, e);
    await pass(d);
    assert.equal(d.screenedSize, 2, 'size 4 refused: next is 2');
    const text = readRecentEvents(f.ctx, 50).map((x) => x.text).join('\n');
    assert.match(text, /train of pre-screened tickets was refused: the next one holds up to 2/);
  } finally { f.cleanup(); }
});

test('with train_prescreened_max 0 (the default) pre-screen passes change nothing', async () => {
  const f = setup();
  try {
    const a = await finished(f, 'a'); const b = await finished(f, 'b');
    const d = dispatcher(f); screen(f, d, b);
    await pass(d);
    assert.equal(f.runs()[0], `cand-${a.id}`, 'the front ticket goes first, alone, as before');
  } finally { f.cleanup(); }
});

test('a pre-screen that passes is remembered, one that fails is not; the setting is validated', async () => {
  const f = setup({ train_prescreened_max: 4, prescreen_ahead: true, prescreen_argv: ['node', 'pre.mjs'] });
  try {
    const a = await finished(f, 'a');
    const d = dispatcher(f);
    d.gateLanes.push({ ids: ['T-9999'], abort: new AbortController(), run: Promise.resolve() });
    d.runGate = async () => ({ status: 'pass', findings: [], summary: 'ok', members: [a.id], conflicts: [] });
    await d.prescreenAhead(preMergeSettings(f.ctx.config)); await d.prescreenIdle();
    assert.equal(d.prescreenPass.get(a.id), sha(f, a));
    for (const bad of [1, -2, 2.5]) assert.throws(() => preMergeSettings({ dispatcher: { pre_merge: { enabled: true, argv: ['x'], train_prescreened_max: bad } } }), /train_prescreened_max/);
  } finally { f.cleanup(); }
});

test('the pre-screen sends a ticket that conflicts with main back at once, with no strike, and screens the clean ones', async () => {
  const f = setup({ train_prescreened_max: 4, prescreen_ahead: true, prescreen_argv: ['node', 'pre.mjs'], prescreen_parallel: 2 });
  try {
    const clash = await finished(f, 'clash', { 'shared.txt': 'branch\n' });
    const clean = await finished(f, 'clean');
    fs.writeFileSync(path.join(f.root, 'shared.txt'), 'main\n'); commitAll(f.root, 'main moves on the same file');
    const d = dispatcher(f);
    d.gateLanes.push({ ids: ['T-9999'], abort: new AbortController(), run: Promise.resolve() });
    const screenedIds = [];
    d.runGate = async (ctx, tickets) => { screenedIds.push(tickets[0].id); return { status: 'pass', findings: [], summary: 'ok', members: [tickets[0].id], conflicts: [] }; };
    await d.prescreenAhead(preMergeSettings(f.ctx.config)); await d.prescreenIdle();
    const byId = Object.fromEntries(listEntities(f.ctx, 'tickets').map((t) => [t.id, t]));
    assert.notEqual(byId[clash.id].status, 'done', 'the clashing ticket is back with its worker');
    assert.equal(byId[clash.id].gate_failures ?? 0, 0, 'no strike');
    assert.equal(byId[clean.id].status, 'done');
    assert.deepEqual(screenedIds, [clean.id], 'only the clean ticket was screened');
    assert.equal(d.prescreenPass.get(clean.id), sha(f, clean));
  } finally { f.cleanup(); }
});

// Merge plan 5.7: the passes survive a dispatcher restart or reload.
async function screened(f, d, t) {
  d.prescreened.set(t.id, sha(f, t));
  await d.prescreenOne(t, preMergeSettings(f.ctx.config));
}

test('a pre-screen pass is saved, and a new dispatcher (a restart or reload) still has it', async () => {
  const f = setup({ train_prescreened_max: 6, prescreen_argv: ['node', 'gate.mjs'] });
  try {
    const a = await finished(f, 'a'); const b = await finished(f, 'b');
    const d = dispatcher(f);
    await screened(f, d, a);
    assert.equal(sha(f, a), d.prescreenPass.get(a.id));
    const d2 = dispatcher(f); // the restarted process
    assert.equal(await d2.passedPrescreen(a), true, 'a kept its pass');
    assert.equal(await d2.passedPrescreen(b), false, 'b never had one');
    assert.equal(d2.prescreened.get(a.id), sha(f, a), 'a is not pre-screened a second time');
  } finally { f.cleanup(); }
});

test('a saved pass is dropped when the branch has moved, and the drop is saved too', async () => {
  const f = setup({ train_prescreened_max: 6, prescreen_argv: ['node', 'gate.mjs'] });
  try {
    const a = await finished(f, 'a');
    const d = dispatcher(f);
    await screened(f, d, a);
    const w = (await ensureWorktree(f.ctx, a.id)).path; // a worker adds a commit after the restart
    fs.writeFileSync(path.join(w, 'more.txt'), 'x\n'); commitAll(w, 'more');
    const d2 = dispatcher(f);
    assert.equal(await d2.passedPrescreen(a), false);
    assert.equal(await dispatcher(f).passedPrescreen(a), false, 'a third process does not get it back');
    assert.equal(dispatcher(f).prescreenPass.has(a.id), false);
  } finally { f.cleanup(); }
});

test('an unreadable or malformed saved file is an empty set, and a pass for a ticket that is no longer finished is dropped', async () => {
  const f = setup({ train_prescreened_max: 6, prescreen_argv: ['node', 'gate.mjs'] });
  try {
    const a = await finished(f, 'a');
    const file = path.join(f.ctx.stateDir, 'prescreen-pass.json');
    for (const junk of ['{not json', '[1,2]', 'null', '{"T-0001": 5}']) {
      fs.writeFileSync(file, junk);
      assert.equal(dispatcher(f).prescreenPass.size, 0, junk);
    }
    fs.writeFileSync(file, JSON.stringify({ [a.id]: sha(f, a), 'T-9999': sha(f, a) }));
    const d = dispatcher(f);
    assert.deepEqual([...d.prescreenPass.keys()], [a.id], 'T-9999 does not exist');
  } finally { f.cleanup(); }
});

test('a parked ticket is not pre-screened while park_new_work is on (it is not in line for the gate)', async () => {
  const f = setup({ train_prescreened_max: 4, prescreen_ahead: true, prescreen_argv: ['node', 'pre.mjs'], prescreen_parallel: 2 });
  try {
    const normal = await finished(f, 'normal');
    const parked = await finished(f, 'parked');
    const { updateEntity } = await import('../lib/store.mjs');
    updateEntity(f.ctx, 'tickets', parked.id, (t) => { t.tags = ['parked']; });
    f.ctx.config.dispatcher.park_new_work = true;
    const d = dispatcher(f);
    d.gateLanes.push({ ids: ['T-9999'], abort: new AbortController(), run: Promise.resolve() });
    const screenedIds = [];
    d.runGate = async (ctx, tickets) => { screenedIds.push(tickets[0].id); return { status: 'pass', findings: [], summary: 'ok', members: [tickets[0].id], conflicts: [] }; };
    await d.prescreenAhead(preMergeSettings(f.ctx.config)); await d.prescreenIdle();
    assert.deepEqual(screenedIds, [normal.id]);
  } finally { f.cleanup(); }
});

// 2026-11-29 18:20: the only saved pass belonged to a parked ticket. It made the train "pre-screened only", every other
// ticket was skipped for having no pass and the parked one for being held: no train, so no pre-screen either, for good.
test('a pre-screen pass on a parked ticket does not stop the others; it counts again once the hold is off', async () => {
  const f = setup({ train_prescreened_max: 6 });
  try {
    const a = await finished(f, 'a'); const parked = await finished(f, 'parked'); const b = await finished(f, 'b');
    const { updateEntity } = await import('../lib/store.mjs');
    updateEntity(f.ctx, 'tickets', parked.id, (t) => { t.tags = ['parked']; });
    f.ctx.config.dispatcher.park_new_work = true;
    const d = dispatcher(f); screen(f, d, parked);
    await pass(d);
    assert.deepEqual(f.runs(), [`cand-${a.id}`], 'the front ticket goes as with no pass at all');
    await pass(d);
    assert.equal(f.runs().at(-1), `cand-${b.id}`);
    assert.equal(d.prescreenPass.get(parked.id), sha(f, parked), 'the parked ticket keeps its pass');
    assert.equal(listEntities(f.ctx, 'tickets').find((t) => t.id === parked.id).status, 'done', 'and is not merged');
    f.ctx.config.dispatcher.park_new_work = false;
    await pass(d);
    assert.equal(f.runs().at(-1), `cand-${parked.id}`, 'with the hold off it goes');
  } finally { f.cleanup(); }
});

test('a pre-screen pass on a ticket held until main moves does not stop the others', async () => {
  const f = setup({ train_prescreened_max: 6 });
  try {
    const a = await finished(f, 'a'); const held = await finished(f, 'held');
    const d = dispatcher(f); screen(f, d, held);
    d.heldOnMain.set(held.id, git(f.root, 'rev-parse', 'main').trim());
    await pass(d);
    assert.deepEqual(f.runs(), [`cand-${a.id}`]);
  } finally { f.cleanup(); }
});
