// Deferral expiry watch: a dated deferral in the fitness manifest can never expire unseen.
import test from 'node:test';
import assert from 'node:assert/strict';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { daysUntil, dueAlerts, parseDeferrals, runDeferralWatch, ticketState } from '../lib/deferrals.mjs';
import { listItems } from '../lib/items.mjs';
import { readJson, readRecentEvents } from '../lib/store.mjs';
import { makeFactory } from './helpers.mjs';

const EXPIRES = '2026-11-30';
const manifest = (rows) => JSON.stringify({ activation: rows });
const row = (check, ticket, expires = EXPIRES, command = []) => ({ check, command, deferral: { ticket, expires, adr: '0002-deployment-model.md' } });
const at = (days, extra = '') => new Date(Date.parse(`${EXPIRES}T${extra || '12:00:00'}Z`) - days * 86_400_000);
const T = (id, status) => ({ id, status });
const ctxAt = (f, when) => { f.ctx.now = () => when; };
const pass = (f, text, tickets, unmerged = []) => runDeferralWatch(f.ctx, { readManifest: async () => text, unmergedOf: async () => new Set(unmerged), tickets });
const open = (f) => listItems(f.ctx, 'actions').filter((a) => a.status === 'open');

test('days are counted in UTC, not local time', () => {
  assert.equal(daysUntil(EXPIRES, new Date('2026-11-29T23:59:59Z')), 1);
  assert.equal(daysUntil(EXPIRES, new Date('2026-11-30T00:00:00Z')), 0);
  assert.equal(daysUntil(EXPIRES, new Date('2026-11-30T23:59:59Z')), 0);
  assert.equal(daysUntil(EXPIRES, new Date('2026-12-01T00:00:00Z')), -1);
  assert.equal(daysUntil(EXPIRES, new Date('2026-11-30T23:30:00-05:00')), -1, '23:30 in New York is already 04:30 UTC on 1 December');
});

test('ticket state: merged only when done and on main', () => {
  assert.equal(ticketState(undefined, new Set()), 'missing');
  assert.equal(ticketState(T('T-1', 'cancelled'), new Set()), 'cancelled');
  assert.equal(ticketState(T('T-1', 'backlog'), new Set()), 'backlog');
  for (const s of ['ready', 'in_progress', 'review', 'qa', 'blocked']) assert.equal(ticketState(T('T-1', s), new Set()), 'open', s);
  assert.equal(ticketState(T('T-1', 'done'), new Set(['T-1'])), 'open', 'done but not on main');
  assert.equal(ticketState(T('T-1', 'done'), new Set()), 'merged');
});

// [days before expiry, ticket status, expected levels]
const TABLE = [
  [40, 'ready', []], [40, 'backlog', []], [40, 'cancelled', ['ticket']], [40, 'missing', ['ticket']],
  [22, 'backlog', []], [21, 'backlog', ['d21']], [20, 'backlog', ['ticket', 'd21']], [21, 'ready', ['d21']], [8, 'in_progress', ['d21']],
  [7, 'ready', ['d7']], [3, 'blocked', ['d7']], [2, 'ready', ['d2']], [0, 'review', ['d2']],
  [0, 'cancelled', ['ticket', 'd2']], [10, 'cancelled', ['ticket', 'd21']], [10, 'missing', ['ticket', 'd21']], [10, 'backlog', ['ticket', 'd21']],
  [5, 'done-unmerged', ['d7']], [5, 'done', []], [0, 'done', []], [40, 'done', []],
  [-1, 'ready', ['expired']], [-1, 'done', ['expired']], [-9, 'cancelled', ['expired']],
];
for (const [days, status, want] of TABLE) {
  test(`${days} days before expiry, ticket ${status}: ${want.join('+') || 'no alert'}`, () => {
    const tickets = new Map(status === 'missing' ? [] : [['T-9', T('T-9', status.startsWith('done') ? 'done' : status)]]);
    const got = dueAlerts([{ check: 'P3', ticket: 'T-9', expires: EXPIRES, adr: 'a.md', hasCommand: false }], { tickets, unmerged: new Set(status === 'done-unmerged' ? ['T-9'] : []), now: at(days) });
    assert.deepEqual(got.map((a) => a.level).sort(), [...want].sort());
    for (const a of got) { assert.match(a.title, /P3/); assert.match(a.title, /2026-11-30/); assert.match(a.title, /T-9/); assert.match(a.detail, /ADR-0002/); assert.match(a.detail, /never extends/); }
  });
}

test('a check that has its command is not watched, before or after the date', () => {
  const e = [{ check: 'P3', ticket: 'T-9', expires: EXPIRES, adr: 'a.md', hasCommand: true }];
  for (const d of [30, 5, 0, -3]) assert.deepEqual(dueAlerts(e, { tickets: new Map(), unmerged: new Set(), now: at(d) }), []);
});

test('parse: rows anywhere in the manifest, empty deferrals skipped, bad rows reported, bad JSON throws', () => {
  const text = JSON.stringify({ a: [row('P3', 'T-1'), { check: 'X', command: ['go'], deferral: {} }, { check: 'Y', deferral: { ticket: 'T-2', expires: '2026-02-30' } }, { check: 'Z', deferral: { ticket: 'nope', expires: EXPIRES } }], deep: { rows: [row('U3', 'T-3', '2027-01-30', ['go', 'test'])] } });
  const p = parseDeferrals(text);
  assert.deepEqual(p.entries.map((e) => [e.check, e.ticket, e.hasCommand]), [['P3', 'T-1', false], ['U3', 'T-3', true]]);
  assert.equal(p.problems.length, 2);
  assert.throws(() => parseDeferrals('{ nope'));
});

test('a pass files one action per deferral per level, names the check, date and ticket, and never repeats', async () => {
  const f = makeFactory();
  try {
    const text = manifest([row('P3', 'T-1'), row('P4', 'T-2')]);
    const tickets = [T('T-1', 'ready'), T('T-2', 'cancelled')];
    ctxAt(f, at(40));
    let r = await pass(f, text, tickets);
    assert.deepEqual(r.filed, ['P4|2026-11-30|T-2|ticket'], 'the cancelled ticket alerts at once, even 40 days out');
    r = await pass(f, text, tickets);
    assert.deepEqual(r.filed, [], 'same state: nothing new');
    ctxAt(f, at(20)); r = await pass(f, text, tickets);
    assert.deepEqual(r.filed.sort(), ['P3|2026-11-30|T-1|d21', 'P4|2026-11-30|T-2|d21']);
    ctxAt(f, at(19)); assert.deepEqual((await pass(f, text, tickets)).filed, []);
    ctxAt(f, at(6)); assert.equal((await pass(f, text, tickets)).filed.length, 2, 'd7 for both');
    ctxAt(f, at(1)); assert.equal((await pass(f, text, tickets)).filed.length, 2, 'd2 for both');
    ctxAt(f, at(-1)); assert.equal((await pass(f, text, tickets)).filed.length, 2, 'expired for both');
    ctxAt(f, at(-5)); assert.equal((await pass(f, text, tickets)).filed.length, 0, 'expired alerts once');
    const titles = open(f).map((a) => a.title);
    assert.equal(titles.length, 9);
    assert.equal(new Set(titles).size, 9, 'no two actions alike');
    assert.ok(titles.every((t) => /P[34]/.test(t) && /2026-11-30/.test(t) && /T-[12]/.test(t)));
  } finally { f.cleanup(); }
});

test('jumping straight to 5 days files only the d7 alert, and the wider d21 is not filed later', async () => {
  const f = makeFactory();
  try {
    const text = manifest([row('P3', 'T-1')]);
    ctxAt(f, at(5)); assert.deepEqual((await pass(f, text, [T('T-1', 'ready')])).filed, ['P3|2026-11-30|T-1|d7']);
    assert.deepEqual((await pass(f, text, [T('T-1', 'ready')])).filed, []);
  } finally { f.cleanup(); }
});

test('what was alerted survives a restart (state file)', async () => {
  const f = makeFactory();
  try {
    const tickets = [T('T-1', 'ready')];
    ctxAt(f, at(1));
    assert.equal((await pass(f, manifest([row('P3', 'T-1')]), tickets)).filed.length, 1);
    assert.deepEqual(Object.keys(readJson(`${f.ctx.stateDir}/deferral-watch.json`).alerted), ['P3|2026-11-30|T-1|d2'], 'saved on disk, not only in memory');
    const again = await runDeferralWatch(f.ctx, { readManifest: async () => manifest([row('P3', 'T-1')]), unmergedOf: async () => new Set(), tickets });
    assert.deepEqual(again.filed, []);
    assert.equal(open(f).length, 1);
  } finally { f.cleanup(); }
});

test('an amended expiry date starts over', async () => {
  const f = makeFactory();
  try {
    const tickets = [T('T-1', 'ready')];
    ctxAt(f, at(1));
    await pass(f, manifest([row('P3', 'T-1')]), tickets);
    const r = await pass(f, manifest([row('P3', 'T-1', '2026-12-01')]), tickets);
    assert.deepEqual(r.filed, ['P3|2026-12-01|T-1|d2'], 'with the date moved a day the deferral is a new one and alerts again');
  } finally { f.cleanup(); }
});

test('a merged ticket gives no alert; the same ticket done but not on main does', async () => {
  const f = makeFactory();
  try {
    const text = manifest([row('P3', 'T-1')]);
    ctxAt(f, at(1));
    assert.deepEqual((await pass(f, text, [T('T-1', 'done')])).filed, []);
    assert.equal((await pass(f, text, [T('T-1', 'done')], ['T-1'])).filed.length, 1);
  } finally { f.cleanup(); }
});

test('bad manifest JSON never throws and leaves one event, not one per pass; a fixed manifest works again', async () => {
  const f = makeFactory();
  try {
    ctxAt(f, at(1));
    for (let i = 0; i < 3; i++) assert.equal((await pass(f, '{ not json', [])).problem, 'bad manifest');
    const ev = () => readRecentEvents(f.ctx, 50).filter((e) => /deferral watch/.test(e.text));
    assert.equal(ev().length, 1);
    assert.match(ev()[0].text, /not valid JSON/);
    const r = await runDeferralWatch(f.ctx, { readManifest: async () => { throw new Error('git broke'); }, tickets: [] });
    assert.match(r.problem, /git broke/);
    assert.equal((await pass(f, manifest([row('P3', 'T-1')]), [T('T-1', 'ready')])).filed.length, 1);
    const bad = await pass(f, JSON.stringify({ r: [{ check: 'Q', deferral: { ticket: 'T-1', expires: 'soon' } }, row('P3', 'T-1')] }), [T('T-1', 'ready')]);
    assert.match(readRecentEvents(f.ctx, 50).map((e) => e.text).join('\n'), /cannot be watched: Q:/);
    assert.deepEqual(bad.filed, [], 'the good row is still evaluated (already alerted)');
  } finally { f.cleanup(); }
});

test('a repo without the manifest is simply not watched', async () => {
  const f = makeFactory();
  try {
    assert.deepEqual(await runDeferralWatch(f.ctx, { readManifest: async () => null }), { filed: [], problem: null });
    assert.equal(readRecentEvents(f.ctx, 20).filter((e) => /deferral watch/.test(e.text)).length, 0);
  } finally { f.cleanup(); }
});

test('the dispatcher runs the watch at most once an hour, in the background, and a failure is reported once and does not stop it', async () => {
  const f = makeFactory();
  try {
    const d = new Dispatcher(f.ctx); d.shared = false;
    let calls = 0; let fail = false;
    d.deferralWatch = async () => { calls++; if (fail) throw new Error('boom'); };
    d.maybeWatchDeferrals(); await d.deferralIdle();
    d.maybeWatchDeferrals(); await d.deferralIdle();
    assert.equal(calls, 1, 'not twice in the same hour');
    f.clock.advance(61 * 60_000); fail = true;
    d.maybeWatchDeferrals(); await d.deferralIdle();
    assert.equal(calls, 2);
    assert.match(readRecentEvents(f.ctx, 20).map((e) => e.text).join('\n'), /deferral watch failed: boom/);
    f.clock.advance(61 * 60_000); fail = false;
    d.maybeWatchDeferrals(); await d.deferralIdle();
    assert.equal(calls, 3);
    assert.equal(d.deferralRun, null);
  } finally { f.cleanup(); }
});
