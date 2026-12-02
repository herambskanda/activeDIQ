// Merge plan 5.12: a cheap check of the combined train runs before its full gate run. It can refuse or split a train
// after minutes instead of after a full run; it can never merge anything.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { preMergeSettings, runPreMergeTrain } from '../lib/premerge.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { listEntities, readRecentEvents } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

// Each script records the tree it ran in, and fails on its own kind of violation file, naming that file:
// `quick-*` is seen by both runs, `slow-*` only by the full gate, `vague-*` fails the check without naming a file.
const script = (kind, sees) => `import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(process.env.RUN_LOG, '${kind} ' + path.basename(process.cwd()) + '\\n');
const names = fs.readdirSync('.');
for (const n of names.filter((x) => ${sees}.test(x))) console.error(n + ':1: P1 (ADR-0002 fitness function): bad');
if (names.some((x) => /^vague-/.test(x))) console.error('P2 (ADR-0002 fitness function): something is wrong');
process.exit(names.some((x) => ${sees}.test(x) || /^vague-/.test(x)) ? 1 : 0);
`;

function setup(pm = {}) {
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'tck-')), 'runs.txt');
  process.env.RUN_LOG = log;
  const f = makeFactory({ config: (c) => {
    c.dispatcher.pre_merge = { enabled: true, argv: ['node', 'gate.mjs'], timeout_minutes: 5, train_size: 1, train_prescreened_max: 6, culprit_split: true, train_check_argv: ['node', 'check.mjs'], ...pm };
  } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'gate.mjs'), script('full', '/^(quick|slow)-/'));
  fs.writeFileSync(path.join(f.root, 'check.mjs'), script('check', '/^quick-/'));
  commitAll(f.root, 'ci fixture');
  const runs = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean).map((l) => l.replace(/-\d+-[0-9a-f]{8}$/, '')).filter((l) => !/ base-/.test(l)) : []); // without the comparison runs on main
  return { ...f, runs, cleanup: () => { f.cleanup(); fs.rmSync(path.dirname(log), { recursive: true, force: true }); } };
}
let minute = 0;
async function finished(f, title, bad = null) {
  const t = createTicket(f.ctx, ticketInput({ title, status: 'ready' }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  fs.writeFileSync(path.join(wt.path, `work-${t.id}.txt`), 'work\n');
  if (bad) fs.writeFileSync(path.join(wt.path, `${bad}-${t.id}.txt`), 'x\n');
  commitAll(wt.path, `work ${t.id}`);
  f.ctx.now = () => new Date(Date.UTC(2026, 10, 1, 10, minute++));
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  return t;
}
async function train(f, ...bad) {
  const ts = [];
  for (const b of bad) ts.push(await finished(f, `t${ts.length}`, b));
  const d = new Dispatcher(f.ctx);
  d.shared = false;
  for (const t of ts) d.prescreenPass.set(t.id, git(f.root, 'rev-parse', `refs/heads/factory/${t.id}`).trim());
  return { d, ts };
}
const pass = async (d) => { await d.mergePass(); await d.gateIdle(); };
const merged = (f, t) => git(f.root, 'ls-tree', '--name-only', 'main').split('\n').includes(`work-${t.id}.txt`);
const status = (f, t) => listEntities(f.ctx, 'tickets').find((x) => x.id === t.id).status;
const events = (f) => readRecentEvents(f.ctx, 200).map((x) => x.text).join('\n');
const dirOf = (ts) => `cand-${ts.length > 1 ? 'train-' : ''}${ts.map((t) => t.id).join('+')}`;

test('a clean train is checked, then gets the full gate, then merges', async () => {
  const f = setup();
  try {
    const { d, ts } = await train(f, null, null, null);
    await pass(d);
    assert.deepEqual(f.runs(), [`check ${dirOf(ts)}`, `full ${dirOf(ts)}`]);
    assert.ok(ts.every((t) => merged(f, t)));
    assert.equal(d.screenedSize, 5);
  } finally { f.cleanup(); }
});

test('a bad ticket the check can name is refused without a full run on it; the rest are checked and gated once', async () => {
  const f = setup();
  try {
    const { d, ts } = await train(f, null, 'quick', null, null);
    await pass(d);
    const [a, bad, c, e] = ts;
    assert.deepEqual(f.runs(), [`check ${dirOf(ts)}`, `check ${dirOf([a, c, e])}`, `full ${dirOf([a, c, e])}`]);
    assert.ok([a, c, e].every((t) => merged(f, t)));
    assert.ok(!merged(f, bad));
    assert.equal(status(f, bad), 'in_progress');
    assert.equal(d.screenedSize, 4, 'no full run was wasted, so the train size is not cut');
    assert.match(events(f), /train check refused .* before the full gate run/);
  } finally { f.cleanup(); }
});

test('when the check cannot name the ticket the train is halved, and no full run ever includes the bad one except to judge it alone', async () => {
  const f = setup();
  try {
    const { d, ts } = await train(f, null, null, 'vague', null);
    await pass(d);
    const [a, b, bad, e] = ts;
    assert.ok([a, b, e].every((t) => merged(f, t)), events(f));
    assert.ok(!merged(f, bad));
    assert.equal(status(f, bad), 'in_progress');
    assert.ok(!f.runs().some((r) => r.startsWith('full ') && r.includes(bad.id)), f.runs().join('\n'));
    assert.equal(d.screenedSize, 4);
  } finally { f.cleanup(); }
});

test('a clean check merges nothing by itself: what only the full gate sees is still refused', async () => {
  const f = setup();
  try {
    const { d, ts } = await train(f, null, 'slow');
    await pass(d);
    assert.deepEqual(f.runs().slice(0, 2), [`check ${dirOf(ts)}`, `full ${dirOf(ts)}`]);
    assert.ok(merged(f, ts[0]));
    assert.ok(!merged(f, ts[1]));
    assert.equal(d.screenedSize, 2, 'a full run was refused, so the size is halved as before');
  } finally { f.cleanup(); }
});

test('a check that cannot judge never blocks a merge: the full gate runs', async () => {
  const f = setup();
  try {
    const { d, ts } = await train(f, null, null);
    d.runGate = async (ctx, group, opts) => { if (opts.argv) throw new Error('timed out'); return runPreMergeTrain(ctx, group, opts); };
    await pass(d);
    assert.deepEqual(f.runs(), [`full ${dirOf(ts)}`]);
    assert.ok(ts.every((t) => merged(f, t)));
    assert.match(events(f), /train check on .* could not judge \(timed out\); running the full gate/);
  } finally { f.cleanup(); }
});

test('a ticket going alone from the start, and any train with the setting off, gets no extra check', async () => {
  for (const [pm, n] of [[{}, 1], [{ train_check_argv: null }, 3]]) {
    const f = setup(pm);
    try {
      const { d, ts } = await train(f, ...Array(n).fill(null));
      await pass(d);
      assert.deepEqual(f.runs(), [`full ${dirOf(ts)}`]);
    } finally { f.cleanup(); }
  }
});

test('train_check_argv is off by default and must be null or a list of strings', () => {
  const of = (v) => preMergeSettings({ dispatcher: { pre_merge: { enabled: true, argv: ['x'], ...v } } });
  assert.equal(of({}).train_check_argv, null);
  for (const bad of [[], 'make', [1], false]) assert.throws(() => of({ train_check_argv: bad }), /train_check_argv/);
});

// The gate throws this when it cannot judge; the text differs run to run only in its log path.
const noVerdict = (n = 1) => new Error(`pre-merge: setup failed, so tests may never have run; the gate cannot pass the merge result. Logs: /tmp/x/run-${n}.log`);
const noVerdictActions = (f) => listEntities(f.ctx, 'actions').filter((a) => /cannot judge/.test(a.title));
const fail = async (d, group, err) => { d.runGate = async () => { throw err; }; await d.gateGroup(group).catch(() => {}); };

test('a gate that keeps failing to judge waits longer each time and tells the CEO once, however the train changes', async () => {
  const f = setup({ train_check_argv: null });
  try {
    const { d, ts } = await train(f, null, null, null);
    const [a, b, c] = ts;
    let now = Date.UTC(2026, 11, 1, 8, 0);
    f.ctx.now = () => new Date(now);
    const waits = [];
    // a different train every time: the streak must not depend on which tickets were in it
    for (const [i, group] of [[a], [b], [a, c], [b, c], [a, b, c], [c]].entries()) {
      await fail(d, group, noVerdict(i));
      waits.push(Math.round((d.gateRetryAt.get(group[0].id) - now) / 60_000));
      now += 200 * 60_000;
    }
    assert.deepEqual(waits, [10, 20, 40, 80, 120, 120]);
    assert.equal(noVerdictActions(f).length, 1, 'one action for the streak, raised on the third time only');
    assert.match(events(f), /3 gate runs in a row .* ended with no verdict/);
  } finally { f.cleanup(); }
});

test('the streak survives a restart, and a verdict, another reason or another main commit ends it', async () => {
  const f = setup({ train_check_argv: null });
  try {
    const { d, ts } = await train(f, null, null);
    const [a, b] = ts;
    const waitAfter = async (disp, group, err) => {
      const t0 = f.ctx.now().getTime();
      await fail(disp, group, err);
      return Math.round((disp.gateRetryAt.get(group[0].id) - t0) / 60_000);
    };
    f.ctx.now = () => new Date(Date.UTC(2026, 11, 1, 8, 0));
    assert.equal(await waitAfter(d, [a], noVerdict()), 10);
    const d2 = new Dispatcher(f.ctx); // the factory restarted
    d2.shared = false;
    assert.equal(await waitAfter(d2, [b], noVerdict()), 20);
    assert.equal(await waitAfter(d2, [a], new Error('pre-merge: the run for x timed out after 5 minutes')), 10, 'another reason starts again');
    assert.equal(await waitAfter(d2, [a], noVerdict()), 10, 'and the first reason starts again too');
    d2.runGate = async () => ({ status: 'blocked', mode: 'new-findings', findings: ['x'], summary: 'refused', log: '/dev/null' });
    await d2.gateGroup([b]).catch(() => {});
    assert.equal(await waitAfter(d2, [a], noVerdict()), 10, 'a verdict ended the streak');
    assert.equal(await waitAfter(d2, [a], noVerdict()), 20);
    fs.writeFileSync(path.join(f.root, 'moved.txt'), 'x\n');
    commitAll(f.root, 'main moved');
    assert.equal(await waitAfter(d2, [a], noVerdict()), 10, 'main moved, so it is another streak');
    assert.equal(noVerdictActions(f).length, 0);
  } finally { f.cleanup(); }
});

test('a stopped gate is not a failed one', async () => {
  const f = setup({ train_check_argv: null });
  try {
    const { d, ts } = await train(f, null);
    d.runGate = async () => { throw noVerdict(); };
    const stopped = new AbortController();
    stopped.abort();
    for (let i = 0; i < 4; i++) await d.gateGroup([ts[0]], stopped.signal).catch(() => {});
    assert.equal(noVerdictActions(f).length, 0);
    assert.equal(fs.existsSync(path.join(f.ctx.stateDir, 'gate-no-verdict.json')), false);
  } finally { f.cleanup(); }
});

test('only a pass or a full-gate refusal ends the streak; a conflict, a train-check refusal and a per-ticket error do not', async () => {
  const f = setup({ train_check_argv: null });
  try {
    const { d, ts } = await train(f, null, null);
    const [a, b] = ts;
    f.ctx.now = () => new Date(Date.UTC(2026, 11, 1, 8, 0));
    const wait = async (group, err) => { const t0 = f.ctx.now().getTime(); await fail(d, group, err); return Math.round((d.gateRetryAt.get(group[0].id) - t0) / 60_000); };
    assert.equal(await wait([a], noVerdict()), 10);
    d.runGate = async () => ({ status: 'conflict', findings: [], summary: 'conflict', conflicts: [], members: [] });
    await d.gateGroup([b]).catch(() => {});
    assert.equal(await wait([a], noVerdict()), 20, 'a conflict verdict did not end it');
    d.checkTrain = async () => ({ status: 'blocked', mode: 'new-findings', findings: ['x'], summary: 'refused early', log: '/dev/null' });
    await d.gateGroup([b]).catch(() => {});
    delete d.checkTrain;
    assert.equal(await wait([a], noVerdict()), 40, 'a train-check refusal did not end it');
    const own = Object.assign(noVerdict(), { ticketIds: [b.id] });
    assert.equal(await wait([b], own), 10, 'a per-ticket error waits 10 minutes');
    assert.equal(await wait([a], noVerdict()), 80, 'and did not count in the streak');
    assert.equal(noVerdictActions(f).length, 1);
  } finally { f.cleanup(); }
});
