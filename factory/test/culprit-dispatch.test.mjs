// Merge plan 4.1: with pre_merge.culprit_split on, a refused train is not halved when every new finding
// names a file only one member changed: that member is refused (reopened, one strike) and the others are
// gated again once. Anything it cannot blame falls back to halving. Off by default.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { preMergeSettings, splitTrain } from '../lib/premerge.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks, unblockTicket } from '../lib/tickets.mjs';
import { ensureWorktree, landedCommit } from '../lib/worktree.mjs';
import { buildMergeQueue } from '../lib/mergequeue.mjs';
import { listEntities, readDispatcherState, readRecentEvents, updateEntity } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

// Like mergetrain.test.mjs, but each finding names the file the faulty ticket changed
// (`violation-tN.txt`), which is what the culprit finder maps a finding by.
const GATE = `import fs from 'node:fs';
import path from 'node:path';
fs.appendFileSync(process.env.TRAIN_LOG, path.basename(process.cwd()) + '|' + fs.readdirSync('.').filter((n) => /^work-/.test(n)).sort().join(',') + '\\n');
let bad = 0;
for (const name of fs.readdirSync('.').filter((n) => /^violation-.*\\.txt$/.test(n)).sort()) {
  console.error(\`\${name}:5: P1 (ADR-0002 fitness function): \${fs.readFileSync(name, 'utf8').trim()}\`);
  bad++;
}
process.exit(bad ? 1 : 0);
`;

function setup({ trainSize, main = {}, split, gate = GATE } = {}) {
  const log = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'train-log-')), 'runs.txt');
  process.env.TRAIN_LOG = log;
  const f = makeFactory({ config: (c) => {
    c.dispatcher.pre_merge = { enabled: true, argv: ['node', 'gate.mjs'], timeout_minutes: 5, ...(trainSize ? { train_size: trainSize } : {}), ...(split === undefined ? {} : { culprit_split: split }) };
  } });
  initRepo(f.root);
  fs.writeFileSync(path.join(f.root, 'gate.mjs'), gate);
  for (const [file, text] of Object.entries(main)) fs.writeFileSync(path.join(f.root, file), text);
  commitAll(f.root, 'ci fixture');
  const lines = () => (fs.existsSync(log) ? fs.readFileSync(log, 'utf8').split('\n').filter(Boolean) : []);
  // A scratch tree's name ends in a per-invocation tag (`-<pid>-<hex>`, T-0696); the tests name runs without it.
  const runs = () => lines().map((l) => l.split('|')[0].replace(/-\d+-[0-9a-f]{8}$/, ''));
  /** What each run's tree held: the work-<ticket>.txt files of the tickets merged into it. */
  const trees = () => lines().map((l) => l.split('|')[1].split(',').filter(Boolean).map((n) => /^work-(T-\d+)\.txt$/.exec(n)[1]));
  return { ...f, runs, trees, cleanup: () => { f.cleanup(); fs.rmSync(path.dirname(log), { recursive: true, force: true }); } };
}

let minute = 0;
/** A done ticket whose branch writes `files`; done times run in creation order. */
async function finished(f, title, files = {}, extra = {}) {
  const t = createTicket(f.ctx, ticketInput({ title, status: 'ready', ...extra }), 'x');
  const wt = await ensureWorktree(f.ctx, t.id);
  fs.writeFileSync(path.join(wt.path, `work-${t.id}.txt`), 'work\n');
  for (const [file, text] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(wt.path, file)), { recursive: true }); fs.writeFileSync(path.join(wt.path, file), text); }
  commitAll(wt.path, `work ${t.id}`);
  f.ctx.now = () => new Date(Date.UTC(2026, 10, 1, 10, minute++));
  claimTicket(f.ctx, t.id);
  for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
  setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
  return t;
}

const buildMergeQueueIds = (f) => buildMergeQueue(f.ctx, {}, false).waiting;
const byId = (f) => Object.fromEntries(listEntities(f.ctx, 'tickets').map((t) => [t.id, t]));
const dispatcher = (f) => { const d = new Dispatcher(f.ctx); d.shared = false; return d; };
const pass = async (d) => { await d.mergePass(); await d.gateIdle(); };
/** The tickets merged into main, oldest first, from the first-parent merge commits. */
const mergedOrder = (f) => git(f.root, 'log', '--first-parent', '--merges', '--reverse', '--format=%s').split('\n').filter(Boolean).map((s) => /^Merge (T-\d+):/.exec(s)[1]);


const events = (f) => readRecentEvents(f.ctx, 120).map((e) => e.text).join('\n');
const whole = (f, ts) => f.runs().filter((r) => r === `cand-train-${ts.map((t) => t.id).join('+')}`).length;

test('culprit_split on: one ticket of four adds a finding in its own file; it alone is refused, the other three are gated once more and merge', async () => {
  const f = setup({ split: true });
  try {
    const ts = [];
    for (let i = 0; i < 4; i++) ts.push(await finished(f, `ticket ${i + 1}`, i === 2 ? { 'violation-t3.txt': 'CloudThing3 names a deployment profile\n' } : {}));
    const d = dispatcher(f);
    await pass(d);

    const out = byId(f);
    const bad = ts[2];
    assert.deepEqual([out[bad.id].status, out[bad.id].gate_failures], ['in_progress', 1], 'the faulty ticket is reopened with one strike');
    assert.match(out[bad.id].notes.at(-1).text, /CloudThing3/);
    const others = ts.filter((t) => t !== bad);
    for (const t of others) assert.ok(out[t.id].links.merged, `${t.id} merged`);
    assert.deepEqual(mergedOrder(f), others.map((t) => t.id));
    const gated = f.runs().filter((r) => r.startsWith('cand-'));
    assert.equal(gated.length, 2, `the whole train once, then the three kept tickets once (${gated.join(', ')})`);
    assert.equal(whole(f, ts), 1);
    assert.equal(gated[1], `cand-train-${others.map((t) => t.id).join('+')}`);
    assert.match(events(f), /every new finding that names a file is in a file only T-\d+ changed, so refusing it; gating /);
    assert.doesNotMatch(events(f), /splitting it in halves/);
    assert.equal(git(f.root, 'status', '--porcelain', '--untracked-files=no'), '');
  } finally { f.cleanup(); }
});

test('culprit_split on: two faulty tickets are both refused and the other two merge, in two gate runs', async () => {
  const f = setup({ split: true });
  try {
    const ts = [];
    for (let i = 0; i < 4; i++) ts.push(await finished(f, `ticket ${i + 1}`, i === 0 || i === 3 ? { [`violation-t${i + 1}.txt`]: `Cloud${i + 1} names a deployment profile\n` } : {}));
    await pass(dispatcher(f));
    const out = byId(f);
    assert.deepEqual([ts[0], ts[3]].map((t) => out[t.id].status), ['in_progress', 'in_progress']);
    assert.deepEqual(mergedOrder(f), [ts[1].id, ts[2].id]);
    assert.equal(f.runs().filter((r) => r.startsWith('cand-')).length, 2);
  } finally { f.cleanup(); }
});

test('culprit_split on: a finding no ticket can be blamed for falls back to halving', async () => {
  const f = setup({ split: true, main: {} });
  try {
    const ts = [];
    // The finding names internal/<name>/x.go, a file nobody changed: nobody can be blamed.
    for (let i = 0; i < 4; i++) ts.push(await finished(f, `ticket ${i + 1}`, i === 1 ? { 'violation-t2.txt': 'CloudThing2 names a deployment profile\n', 'gate.mjs': GATE.replace('`${name}:5:', '`internal/${name.slice(10, -4)}/x.go:5:').replace('\\`\\${name}:5:', '') } : {}));
    await pass(dispatcher(f));
    assert.match(events(f), /splitting it in halves/);
    assert.doesNotMatch(events(f), /every new finding that names a file is in a file only/);
  } finally { f.cleanup(); }
});

test('culprit_split off (the default): the same refused train is halved, as before', async () => {
  const f = setup();
  try {
    const ts = [];
    for (let i = 0; i < 4; i++) ts.push(await finished(f, `ticket ${i + 1}`, i === 2 ? { 'violation-t3.txt': 'CloudThing3 names a deployment profile\n' } : {}));
    await pass(dispatcher(f));
    assert.match(events(f), /splitting it in halves/);
    assert.ok(f.runs().filter((r) => r.startsWith('cand-')).length > 2, 'halving needs more runs than the culprit finder');
    assert.equal(mergedOrder(f).length, 3);
  } finally { f.cleanup(); }
});

test('culprit_split must be a boolean', () => {
  assert.throws(() => preMergeSettings({ dispatcher: { pre_merge: { enabled: true, argv: ['x'], culprit_split: 'yes' } } }), /culprit_split must be true or false/);
  assert.equal(preMergeSettings({ dispatcher: { pre_merge: { enabled: true, argv: ['x'] } } }).culprit_split, false);
});

// A failing PACKAGE is only a likely culprit: the ticket that changed it is gated alone, never refused by the train.
const PKG_GATE = GATE.replace(/console\.error\(.*\);/, "console.error(`./${name.slice(10, -4).replace('t', 'pkg')} TestThing FF-KEY-3 [test-failed]: the test failed`);");

test('culprit_split on: a failing package is a suspect, gated alone afterwards (one strike from its own verdict, none from the train)', async () => {
  const f = setup({ split: true, gate: PKG_GATE });
  try {
    const ts = [];
    for (let i = 0; i < 4; i++) ts.push(await finished(f, `ticket ${i + 1}`, i === 2 ? { 'violation-t3.txt': 'x\n', 'pkg3/a.txt': 'a\n' } : {}));
    await pass(dispatcher(f));
    const out = byId(f);
    const bad = ts[2];
    assert.deepEqual([out[bad.id].status, out[bad.id].gate_failures], ['in_progress', 1], 'one strike, from its own solo verdict');
    assert.deepEqual(mergedOrder(f), ts.filter((t) => t !== bad).map((t) => t.id));
    const gated = f.runs().filter((r) => r.startsWith('cand-'));
    assert.equal(gated.length, 3, `the train, the three others, then the suspect alone (${gated.join(', ')})`);
    assert.equal(gated[2], `cand-${bad.id}`);
    assert.match(events(f), /changed the failing package and is gated alone afterwards/);
  } finally { f.cleanup(); }
});

// Step 2a: two members add the same declaration to one file in different places. Each merges cleanly with main, the
// gate fails on the pair: nobody's own fault. The later one goes back WITHOUT a strike, the rest is gated once more.
const CLASH_GATE = GATE.replace('let bad = 0;', `let bad = 0;
const shared = fs.existsSync('shared.go') ? fs.readFileSync('shared.go', 'utf8') : '';
if ((shared.match(/func Dup\\(\\)/g) ?? []).length > 1) { console.error('shared.go:21:6: Dup already declared at shared.go:2:6'); bad++; }`);
const SHARED = ['package x', ...Array.from({ length: 18 }, (_, i) => `// line ${i}`), 'var last = 1', ''].join('\n');
const withDup = (at) => SHARED.split('\n').map((l, i) => (i === at ? 'func Dup() {}' : l)).join('\n');

test('culprit_split on: a declaration clash holds the LATER member (no strike) until the earlier one merged, then sends it to its owner once', async () => {
  const f = setup({ split: true, gate: CLASH_GATE, main: { 'shared.go': SHARED } });
  try {
    const ts = [];
    for (let i = 0; i < 4; i++) ts.push(await finished(f, `ticket ${i + 1}`, i === 1 ? { 'shared.go': withDup(1) } : i === 3 ? { 'shared.go': withDup(18) } : {}));
    const d = dispatcher(f);
    await pass(d);
    let out = byId(f);
    const [, early, , late] = ts;
    assert.equal(out[late.id].status, 'done', 'it is not handed to a worker yet: that would race the other ticket');
    assert.deepEqual(out[late.id].merge_after, [early.id]);
    assert.equal(out[late.id].gate_failures ?? 0, 0, 'no gate strike for an interaction');
    assert.equal(out[late.id].interaction_requeues, 1);
    for (const t of [ts[0], early, ts[2]]) assert.ok(out[t.id].links.merged, `${t.id} merged`);
    assert.ok(!out[late.id].links.merged);
    assert.deepEqual(mergedOrder(f), [ts[0].id, early.id, ts[2].id]);
    assert.equal(f.runs().filter((r) => r.startsWith('cand-')).length, 2, 'the train once, the three kept tickets once');
    assert.match(events(f), /declares Dup in shared\.go like T-\d+, so T-\d+ waits for the other to merge without a gate strike/);
    assert.doesNotMatch(events(f), /splitting it in halves/);
    await pass(d); // the other ticket is on main now: the held one goes to its owner, once, with a note to rebase
    out = byId(f);
    assert.equal(out[late.id].status, 'in_progress');
    assert.equal(out[late.id].merge_after, null);
    assert.equal(out[late.id].gate_failures ?? 0, 0);
    assert.match(out[late.id].notes.at(-1).text, new RegExp(`${late.id} and ${early.id} both declare Dup in shared\\.go`));
    assert.match(out[late.id].notes.at(-1).text, /Rebase this branch onto main now/);
    assert.equal(f.runs().filter((r) => r.startsWith('cand-')).length, 2, 'the held ticket was never gated');
  } finally { f.cleanup(); }
});

test('a held ticket is not gated while the ticket it waits for is open, and is released when that one is cancelled', async () => {
  const f = setup({ split: true, gate: CLASH_GATE });
  try {
    const e = await finished(f, 'earlier');
    const l = await finished(f, 'later');
    updateEntity(f.ctx, 'tickets', l.id, (t) => { t.merge_after = [e.id]; });
    updateEntity(f.ctx, 'tickets', e.id, (t) => { t.tags = ['embargoed']; }); // keeps the earlier one from merging
    const d = dispatcher(f);
    await pass(d);
    assert.deepEqual(f.runs().filter((r) => r.startsWith('cand-')), [], 'neither is gated: the earlier is embargoed, the later waits for it');
    assert.equal(byId(f)[l.id].status, 'done');
    updateEntity(f.ctx, 'tickets', e.id, (t) => { t.status = 'cancelled'; });
    await pass(d);
    assert.equal(byId(f)[l.id].merge_after, null);
    assert.ok(byId(f)[l.id].links.merged, 'nothing to wait for any more: it is gated and merged');
  } finally { f.cleanup(); }
});

test('the third clash of one ticket counts as a gate strike and tells the CEO', async () => {
  const f = setup({ split: true, gate: CLASH_GATE, main: { 'shared.go': SHARED } });
  try {
    const ts = [];
    for (let i = 0; i < 2; i++) ts.push(await finished(f, `ticket ${i + 1}`, { 'shared.go': withDup(i ? 18 : 1) }));
    updateEntity(f.ctx, 'tickets', ts[1].id, (t) => { t.interaction_requeues = 2; });
    await pass(dispatcher(f));
    const t = byId(f)[ts[1].id];
    assert.deepEqual([t.status, t.gate_failures, t.merge_after ?? null], ['in_progress', 1, null]);
    assert.ok(listEntities(f.ctx, 'actions').some((a) => /keeps clashing/.test(a.title)));
  } finally { f.cleanup(); }
});

test('culprit_split on: a certain culprit plus a finding nobody can be blamed for still drops the culprit and re-gates the rest (it halves then if the finding is real)', async () => {
  // Only runs that contain the faulty ticket print the stray finding too.
  const gate = GATE.replace('process.exit(bad', "if (fs.existsSync('violation-t3.txt')) { console.error('internal/zzz/nobody.go:3: [blueprint §2.5] a finding in a file no ticket changed'); bad++; }\nprocess.exit(bad");
  const f = setup({ split: true, gate });
  try {
    const ts = [];
    for (let i = 0; i < 4; i++) ts.push(await finished(f, `ticket ${i + 1}`, i === 2 ? { 'violation-t3.txt': 'CloudThing3 names a deployment profile\n' } : {}));
    await pass(dispatcher(f));
    const out = byId(f);
    assert.deepEqual([out[ts[2].id].status, out[ts[2].id].gate_failures], ['in_progress', 1]);
    assert.equal(mergedOrder(f).length, 3);
    assert.equal(f.runs().filter((r) => r.startsWith('cand-')).length, 2);
    assert.match(events(f), /1 finding\(s\) name nobody; the rest is gated again in full/);
  } finally { f.cleanup(); }
});

// F2: the earlier ticket counts as merged when git says so (hand merge, branch deleted); a held ticket already on main is not reopened.
async function heldPair(f) {
  const e = await finished(f, 'earlier');
  const l = await finished(f, 'later');
  updateEntity(f.ctx, 'tickets', l.id, (t) => { t.merge_after = [e.id]; t.merge_after_since = f.ctx.now().toISOString(); t.interaction_note = `${l.id} and ${e.id} both declare Dup in shared.go`; });
  updateEntity(f.ctx, 'tickets', e.id, (t) => { t.tags = ['embargoed']; });
  return { e, l };
}

test('F2: the earlier ticket hand-merged with its branch deleted releases the held one to its owner (once)', async () => {
  const f = setup({ split: true, gate: CLASH_GATE });
  try {
    const { e, l } = await heldPair(f);
    const d = dispatcher(f);
    await pass(d);
    assert.equal(byId(f)[l.id].status, 'done', 'still held while the earlier ticket is open');
    git(f.root, 'merge', '--no-ff', '-m', 'hand merge', `factory/${e.id}`);
    git(f.root, 'worktree', 'remove', '--force', byId(f)[e.id].links.worktree);
    git(f.root, 'branch', '-D', `factory/${e.id}`);
    await pass(d);
    const out = byId(f)[l.id];
    assert.equal(out.status, 'in_progress');
    assert.equal(out.merge_after, null);
    assert.match(out.notes.at(-1).text, /Rebase this branch onto main now/);
  } finally { f.cleanup(); }
});

test('F2: a held ticket that was hand-merged meanwhile is recorded as merged, not reopened', async () => {
  const f = setup({ split: true, gate: CLASH_GATE });
  try {
    const { e, l } = await heldPair(f);
    git(f.root, 'merge', '--no-ff', '-m', 'hand merge e', `factory/${e.id}`);
    git(f.root, 'merge', '--no-ff', '-m', 'hand merge l', `factory/${l.id}`);
    await pass(dispatcher(f));
    const out = byId(f)[l.id];
    assert.equal(out.status, 'done');
    assert.ok(out.links.merged, 'recorded as merged');
  } finally { f.cleanup(); }
});

test('F1: after 12 hours a hold ends with one action for the CEO and the ticket goes to the gate', async () => {
  const f = setup({ split: true, gate: CLASH_GATE });
  try {
    const { e, l } = await heldPair(f);
    const d = dispatcher(f);
    await pass(d);
    assert.equal(byId(f)[l.id].merge_after.length, 1, 'held inside the 12 hours');
    const t0 = f.ctx.now().getTime();
    f.ctx.now = () => new Date(t0 + 13 * 3_600_000);
    await pass(d);
    await pass(d);
    const out = byId(f)[l.id];
    assert.equal(out.merge_after, null);
    assert.ok(out.links.merged, 'gated and merged after the release');
    assert.equal(listEntities(f.ctx, 'actions').filter((a) => a.title.includes(`${l.id} was held 12 h for ${e.id}`)).length, 1, 'exactly one action');
  } finally { f.cleanup(); }
});

test('the queue line follows a refused train through its split: each further run shows only its own tickets', async () => {
  const f = setup({ split: false });
  try {
    const ts = [];
    for (let i = 0; i < 4; i++) ts.push(await finished(f, `ticket ${i + 1}`, i === 2 ? { 'violation-t3.txt': 'CloudThing3 names a deployment profile\n' } : {}));
    const d = dispatcher(f);
    const seen = [];
    const run = d.runGate.bind(d);
    d.runGate = async (ctx, group, opts) => {
      const lane = buildMergeQueue(f.ctx, readDispatcherState(f.ctx), true).in_gates[0];
      seen.push({ asked: group.map((t) => t.id), shown: lane.ids, later: lane.later ?? [] });
      return run(ctx, group, opts);
    };
    await pass(d);
    assert.ok(seen.length >= 3, 'the train was split into further runs');
    for (const s of seen) assert.deepEqual(s.shown, s.asked);
    assert.deepEqual(seen[0].later, []);
    const [a, b, c, e] = ts.map((t) => t.id);
    assert.deepEqual(seen[1], { asked: [a, b], shown: [a, b], later: [c, e] });
    assert.deepEqual(readDispatcherState(f.ctx).merge_gates, []);
  } finally { f.cleanup(); }
});
