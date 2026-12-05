// The admission check (`pre_merge.admission`): a finished ticket joins a merge train only after a few cheap checks of the
// pre-done check passed on its branch merged with current main. 2026-12-03: one ticket finished weeks earlier no longer
// compiled against main and cost a train of eight its run.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { admissionSettings, admissionStatus, readAdmission } from '../lib/admission.mjs';
import { advanceTicket, claimTicket, createTicket, setTicketLinks } from '../lib/tickets.mjs';
import { ensureWorktree } from '../lib/worktree.mjs';
import { getEntity, listEntities, readRecentEvents, updateEntity } from '../lib/store.mjs';
import { commitAll, git, initRepo, makeFactory, ticketInput } from './helpers.mjs';

// The gate: logs which tickets its tree holds, and passes.
const GATE = `import fs from 'node:fs';
fs.appendFileSync(process.env.RUNS, 'gate ' + fs.readdirSync('.').filter((n) => /^work-/.test(n)).sort().join(',') + '\\n');
`;
// The cheap check: fails when the merge result holds both halves of a clash; cannot judge while src/docker exists.
const CHECK = `#!/bin/sh
echo check >> "$RUNS"
[ -e src/docker ] && { echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"; exit 1; }
[ -e src/slow ] && sleep 30
if [ -e src/caller ] && [ -e src/new-signature ]; then echo "src/caller: does not fit src/new-signature"; exit 1; fi
exit 0
`;
const CHECKS = [{ name: 'compile', argv: ['sh', 'check.sh'], paths: ['src/'], minutes: 1 }];

function setup(admission = {}) {
  const f = makeFactory({
    config: (c) => {
      c.dispatcher.pre_done = { enabled: false, checks: CHECKS };
      c.dispatcher.pre_merge = {
        enabled: true, argv: ['node', 'gate.mjs'], timeout_minutes: 5, train_size: 4,
        admission: { checks: ['compile'], nice: 0, fill_wait_minutes: 0, ...admission },
      };
    },
  });
  initRepo(f.root);
  fs.mkdirSync(path.join(f.root, 'src'));
  fs.writeFileSync(path.join(f.root, 'src', 'base'), 'base\n');
  fs.writeFileSync(path.join(f.root, 'gate.mjs'), GATE);
  fs.writeFileSync(path.join(f.root, 'check.sh'), CHECK);
  commitAll(f.root, 'fixture');
  const runs = path.join(f.root, '.git', 'runs.txt');
  f.ctx.gateExtraEnv = { RUNS: runs };
  f.lines = () => (fs.existsSync(runs) ? fs.readFileSync(runs, 'utf8').split('\n').filter(Boolean) : []);
  f.checks = () => f.lines().filter((l) => l === 'check').length;
  f.gates = () => f.lines().filter((l) => l.startsWith('gate ')).map((l) => [...l.matchAll(/work-(T-\d+)/g)].map((m) => m[1]));
  f.dispatcher = () => { const d = new Dispatcher(f.ctx); d.shared = false; return d; };
  f.main = (file, text = 'x\n') => { fs.mkdirSync(path.dirname(path.join(f.root, file)), { recursive: true }); fs.writeFileSync(path.join(f.root, file), text); commitAll(f.root, `main ${file}`); };
  let minute = 0;
  f.finished = async (files, { tags = [] } = {}) => {
    const t = createTicket(f.ctx, ticketInput({ title: Object.keys(files).join(' '), status: 'ready', tags }), 'x');
    const wt = await ensureWorktree(f.ctx, t.id);
    for (const [file, text] of Object.entries({ [`work-${t.id}.txt`]: 'work\n', ...files })) {
      fs.mkdirSync(path.dirname(path.join(wt.path, file)), { recursive: true });
      fs.writeFileSync(path.join(wt.path, file), text);
    }
    commitAll(wt.path, `work ${t.id}`);
    f.ctx.now = () => new Date(Date.UTC(2026, 10, 1, 10, minute++));
    claimTicket(f.ctx, t.id);
    for (let i = 0; i < 3; i++) advanceTicket(f.ctx, t.id, 'w', 'ok');
    setTicketLinks(f.ctx, t.id, { branch: wt.branch, worktree: wt.path });
    return { ...t, wt: wt.path };
  };
  f.at = (minutes) => { f.ctx.now = () => new Date(Date.UTC(2026, 10, 1, 12, minutes)); };
  f.status = (t) => getEntity(f.ctx, 'tickets', t.id).status;
  return f;
}

const screen = async (d) => { await d.admitAhead(); await d.admissionIdle(); };
const merge = async (d) => { await d.mergePass(); await d.gateIdle(); };
const events = (f) => readRecentEvents(f.ctx, 500).map((e) => e.text);

test('settings: off by default; the checks are named from the pre-done check', () => {
  assert.equal(admissionSettings({ dispatcher: {} }), null);
  assert.equal(admissionSettings({ dispatcher: { pre_merge: { admission: null } } }), null);
  const pre = { checks: CHECKS };
  assert.equal(admissionSettings({ dispatcher: { pre_done: pre, pre_merge: { admission: { checks: ['compile'] } } } }).parallel, 2);
  assert.throws(() => admissionSettings({ dispatcher: { pre_done: pre, pre_merge: { admission: { checks: ['nope'] } } } }), /nope/);
  assert.throws(() => admissionSettings({ dispatcher: { pre_done: pre, pre_merge: { admission: { checks: [] } } } }), /checks/);
  assert.throws(() => admissionSettings({ dispatcher: { pre_done: pre, pre_merge: { admission: { checks: ['compile'], parallel: 0 } } } }), /parallel/);
});

test('a ticket that no longer fits main never joins a train: it goes back with the finding and no strike, the rest merge in one run', async () => {
  const f = setup();
  try {
    const a = await f.finished({ 'src/a': 'a\n' });
    const bad = await f.finished({ 'src/caller': 'old call\n' });
    const c = await f.finished({ 'src/c': 'c\n' });
    f.main('src/new-signature'); // landed after the ticket was finished: the branch alone is fine, the merge result is not
    f.at(0);
    const d = f.dispatcher();
    await merge(d);
    assert.deepEqual(f.gates(), [], 'nothing has been checked yet, so nothing is gated');
    await screen(d);
    await screen(d);
    await merge(d);
    assert.deepEqual(f.gates(), [[a.id, c.id]]);
    const t = getEntity(f.ctx, 'tickets', bad.id);
    assert.equal(t.status, 'in_progress');
    assert.equal(t.gate_failures, 0);
    assert.match(t.notes.at(-1).text, /src\/caller: does not fit src\/new-signature/);
    assert.ok(events(f).some((x) => x.includes(`${bad.id} failed the admission check`)));
  } finally { f.cleanup(); }
});

test('a pass is kept while main changes nothing the ticket touches, and earned again once it does', async () => {
  const f = setup();
  try {
    const a = await f.finished({ 'src/a': 'a\n' });
    f.at(0);
    const d = f.dispatcher();
    await screen(d);
    assert.equal(f.checks(), 1);
    f.main('knowledge/note.md');
    f.main('lib/elsewhere');
    await screen(d);
    assert.equal(f.checks(), 1);
    assert.equal(readAdmission(f.ctx)[a.id].state, 'pass');
    f.main('src/neighbour');
    await screen(d);
    assert.equal(f.checks(), 2);
    f.main('lib/more'); // another tree: an unchanged one keeps the pre-done machinery's saved pass
    f.at(25 * 60);
    await screen(d);
    assert.equal(f.checks(), 3, 'and after max_age_hours');
  } finally { f.cleanup(); }
});

test('a pre-done pass on the same commit admits without another run', async () => {
  const f = setup();
  try {
    const a = await f.finished({ 'src/a': 'a\n' });
    f.at(0);
    updateEntity(f.ctx, 'tickets', a.id, (t) => { t.pre_done = { state: 'pass', head: git(f.root, 'rev-parse', `factory/${a.id}`).trim(), main: git(f.root, 'rev-parse', 'main').trim(), at: f.ctx.now().toISOString() }; });
    const d = f.dispatcher();
    await screen(d);
    await merge(d);
    assert.equal(f.checks(), 0);
    assert.deepEqual(f.gates(), [[a.id]]);
  } finally { f.cleanup(); }
});

test('a refusal gives way to a later pre-done pass of the same commit', async () => {
  const f = setup({ reopen: { per_hour: 0, max_open: 0 } });
  try {
    const a = await f.finished({ 'src/caller': 'x\n' });
    f.main('src/new-signature');
    f.at(0);
    const d = f.dispatcher();
    await screen(d);
    assert.equal(readAdmission(f.ctx)[a.id].state, 'fail');
    f.at(5);
    updateEntity(f.ctx, 'tickets', a.id, (t) => { t.pre_done = { state: 'pass', head: git(f.root, 'rev-parse', `factory/${a.id}`).trim(), main: git(f.root, 'rev-parse', 'main').trim(), at: f.ctx.now().toISOString() }; });
    await merge(d);
    assert.deepEqual(f.gates(), [[a.id]]);
  } finally { f.cleanup(); }
});

test('a ticket the check cannot judge is retried, then goes to the gate alone; gate-first goes without a check', async () => {
  const f = setup({ retries: 1, retry_minutes: 10 });
  try {
    const stuck = await f.finished({ 'src/docker': 'x\n' });
    const fine = await f.finished({ 'lib/a': 'a\n' }); // no check reads it
    f.at(0);
    const d = f.dispatcher();
    await screen(d);
    await screen(d);
    assert.equal(f.checks(), 1, 'not again before retry_minutes');
    f.at(11);
    await screen(d);
    assert.equal(f.checks(), 2);
    assert.equal(f.status(stuck), 'done', 'no verdict sends nothing back');
    await merge(d);
    assert.deepEqual(f.gates(), [[stuck.id]], 'alone');
    await merge(d);
    assert.ok(f.gates().at(-1).includes(fine.id));
    const first = await f.finished({ 'src/b': 'b\n' }, { tags: ['gate-first'] });
    await merge(d);
    assert.equal(f.gates().length, 3);
    assert.ok(f.gates().at(-1).includes(first.id));
    assert.equal(f.checks(), 2);
  } finally { f.cleanup(); }
});

test('refused tickets are sent back only so fast: the rest stay done, out of every train', async () => {
  const f = setup({ reopen: { per_hour: 1, max_open: 4 }, parallel: 1 });
  try {
    const one = await f.finished({ 'src/caller': 'one\n' });
    const two = await f.finished({ 'src/caller': 'two\n' });
    f.main('src/new-signature');
    f.at(0);
    const d = f.dispatcher();
    for (let i = 0; i < 4; i++) await screen(d);
    assert.deepEqual([one, two].map(f.status).sort(), ['done', 'in_progress']);
    const before = f.checks();
    await screen(d);
    assert.equal(f.checks(), before, 'a refusal is not checked again');
    await merge(d);
    assert.deepEqual(f.gates(), []);
    f.at(61);
    await screen(d);
    assert.deepEqual([one, two].map(f.status), ['in_progress', 'in_progress']);
  } finally { f.cleanup(); }
});

test('an idle gate waits a while for the batch to fill', async () => {
  const f = setup({ fill: 2, fill_wait_minutes: 10, parallel: 1 });
  try {
    const a = await f.finished({ 'src/a': 'a\n' });
    const b = await f.finished({ 'src/b': 'b\n' });
    f.at(0);
    const d = f.dispatcher();
    await screen(d);
    d.admissionRuns.set('T-busy', { promise: Promise.resolve(), abort: new AbortController() });
    await merge(d);
    assert.deepEqual(f.gates(), [], 'one admitted, screening goes on');
    f.at(11);
    await merge(d);
    assert.equal(f.gates().length, 1, 'but not for ever');
    assert.ok(a && b);
  } finally { f.cleanup(); }
});

test('a stop aborts the checks in flight and records nothing', async () => {
  const f = setup();
  try {
    const a = await f.finished({ 'src/slow': 'x\n' });
    f.at(0);
    const d = f.dispatcher();
    await d.admitAhead();
    await new Promise((r) => setTimeout(r, 1500));
    d.stop();
    await d.admissionIdle();
    assert.equal(readAdmission(f.ctx)[a.id], undefined);
    assert.equal(f.status(a), 'done');
    assert.equal(listEntities(f.ctx, 'tickets').length, 1);
  } finally { f.cleanup(); }
});

test('a pass made before a check was added is made again; with the list unchanged or shorter it holds', async () => {
  const f = setup();
  try {
    const t = await f.finished({ 'src/a': 'a\n' });
    const d = f.dispatcher();
    await screen(d);
    assert.equal(readAdmission(f.ctx)[t.id].state, 'pass');
    assert.deepEqual(readAdmission(f.ctx)[t.id].checks, ['compile']);
    const head = readAdmission(f.ctx)[t.id].head;
    const main = git(f.root, 'rev-parse', 'main').trim();
    const state = async (checks) => (await admissionStatus(f.ctx, { ...admissionSettings(f.ctx.config), checks }, getEntity(f.ctx, 'tickets', t.id), head, main)).state;
    assert.equal(await state(['compile']), 'admitted');
    assert.equal(await state(['compile', 'safety']), 'due');
    assert.equal(await state([]), 'admitted');
    // A record from before this change names no checks at all: it is made again.
    const file = path.join(f.ctx.stateDir, 'admission.json');
    const all = readAdmission(f.ctx);
    delete all[t.id].checks;
    fs.writeFileSync(file, JSON.stringify(all));
    assert.equal(await state(['compile']), 'due');
  } finally { f.cleanup(); }
});

test('an admission that comes from a pre-done pass stays good after main moves elsewhere', async () => {
  const f = setup();
  try {
    const t = await f.finished({ 'src/a': 'a\n' });
    const head = git(f.root, 'rev-parse', `factory/${t.id}`).trim();
    const at = '2026-11-01T11:00:00.000Z';
    updateEntity(f.ctx, 'tickets', t.id, (x) => { x.pre_done = { state: 'pass', head, main: git(f.root, 'rev-parse', 'main').trim(), at }; });
    f.at(0);
    const state = async () => (await admissionStatus(f.ctx, admissionSettings(f.ctx.config), getEntity(f.ctx, 'tickets', t.id), head, git(f.root, 'rev-parse', 'main').trim())).state;
    assert.equal(await state(), 'admitted');
    f.main('docs/elsewhere.md');
    assert.equal(await state(), 'admitted');
    assert.equal(await state(), 'admitted', 'the saved copy keeps the checks it stands for');
  } finally { f.cleanup(); }
});
