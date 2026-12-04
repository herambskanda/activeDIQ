// T-2593: the deferral expiry watch warns 14 days before an ADR-0002 activation deferral expires, raises exactly
// one P0 ticket (and a notice) per deferral whose ticket is not moving, and never edits or extends anything.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { Dispatcher } from '../lib/dispatcher.mjs';
import { daysLeft, deferralWatchSettings, ownerFromProducer, parseDeferralTable, runDeferralWatch, DEFERRAL_TAG } from '../lib/deferralwatch.mjs';
import { createTicket } from '../lib/tickets.mjs';
import { listEntities, readDispatcherState, readRecentEvents, updateEntity } from '../lib/store.mjs';
import { AGENTS, makeFactory, ticketInput } from './helpers.mjs';

const MANIFEST = 'tools/fitness/profiles/manifest.json';
const ADR = 'knowledge/development/decisions/0002-deployment-model.md';

/**
 * A factory whose repository holds a profiles manifest with two deferrals expiring on 2026-12-15 (P3, producer
 * directory-engineer) and 2027-01-30 (P2-msi, producer devops-engineer), and the ADR table that approves them.
 */
function setup({ warnDays = 14, config } = {}) {
  const f = makeFactory({ agents: { ...AGENTS, 'devops-engineer': ['sonnet', 'high'] }, config });
  const p3 = createTicket(f.ctx, ticketInput({ title: 'P3 conformance', owner: 'directory-engineer' }), 'test');
  const msi = createTicket(f.ctx, ticketInput({ title: 'P2-msi lab', owner: 'devops-engineer' }), 'test');
  const manifest = {
    decisionsDir: 'knowledge/development/decisions',
    ...(warnDays === undefined ? {} : { deferralWarnDays: warnDays }),
    activation: [
      { check: 'P2-oci', paths: ['packaging/linux-oci/'], command: ['true'] },
      { check: 'P2-msi', paths: ['packaging/windows/'], command: [], deferral: { ticket: msi.id, expires: '2027-01-30', adr: '0002-deployment-model.md' } },
      { check: 'P3', paths: ['internal/connector/*/'], command: [], deferral: { ticket: p3.id, expires: '2026-12-15', adr: '0002-deployment-model.md' } },
    ],
  };
  fs.mkdirSync(path.join(f.root, path.dirname(MANIFEST)), { recursive: true });
  fs.writeFileSync(path.join(f.root, MANIFEST), JSON.stringify(manifest, null, 2));
  fs.mkdirSync(path.join(f.root, path.dirname(ADR)), { recursive: true });
  fs.writeFileSync(path.join(f.root, ADR), `---\nstatus: ratified\n---\n# ADR\n\n**Activation deferrals** (machine-read):\n\n`
    + '| Check | Ticket | Expires | Evidence the check needs | Producer |\n| --- | --- | --- | --- | --- |\n'
    + `| P2-msi | ${msi.id} | 2027-01-30 | MSI | devops-engineer (windows-engineer for MSI content) |\n`
    + `| P3 | ${p3.id} | 2026-12-15 | conformance | directory-engineer, devops-engineer |\n\nAfter the table.\n`);
  const files = () => [MANIFEST, ADR].map((p) => fs.readFileSync(path.join(f.root, p), 'utf8'));
  return { f, p3, msi, files };
}

const raised = (ctx) => listEntities(ctx, 'tickets').filter((t) => (t.tags ?? []).includes(DEFERRAL_TAG));
const notices = (ctx) => listEntities(ctx, 'decisions').filter((d) => d.kind === 'notice');
const setStatus = (ctx, id, status) => updateEntity(ctx, 'tickets', id, (t) => { t.status = status; });

test('days left counts whole UTC days: 14 on the line, 0 on the expiry day, negative after; malformed is null', () => {
  assert.equal(daysLeft('2026-12-15', new Date('2026-11-30T23:59:59Z')), 15);
  assert.equal(daysLeft('2026-12-15', new Date('2026-12-01T00:00:00Z')), 14);
  assert.equal(daysLeft('2026-12-15', new Date('2026-12-15T23:59:00Z')), 0);
  assert.equal(daysLeft('2026-12-15', new Date('2026-12-16T00:00:01Z')), -1);
  assert.equal(daysLeft('15/12/2026', new Date()), null);
  assert.equal(daysLeft('2026-02-30', new Date()), null);
});

test('the ADR table and its producer column are read the way fitness-profiles reads columns 1 to 3', () => {
  const rows = parseDeferralTable('x\n**Activation deferrals** (parsed)\n\n| Check | Ticket | Expires | E | Producer |\n| --- | --- | --- | --- | --- |\n| P3 | T-0929 | 2026-11-30 | e | directory-engineer, devops-engineer |\n\ntext\n| U3 | T-0933 | 2026-11-30 | e | devops-engineer |\n');
  assert.deepEqual(rows, [{ check: 'P3', ticket: 'T-0929', expires: '2026-11-30', producer: 'directory-engineer, devops-engineer' }]);
  assert.equal(ownerFromProducer('devops-engineer (windows-engineer for MSI content)', new Set(['windows-engineer', 'devops-engineer'])), 'devops-engineer');
  assert.equal(ownerFromProducer('MSI (windows-engineer for content)', new Set(['devops-engineer'])), null);
});

test('outside the 14-day line nothing is warned or filed; on it a stalled deferral raises one P0 ticket for the ADR owner and one notice, and a second run files nothing', () => {
  const { f, p3, files } = setup();
  try {
    const before = files();
    f.clock.set('2026-11-30T23:00:00Z'); // P3: 15 days left
    let r = runDeferralWatch(f.ctx);
    assert.deepEqual([r.warnings.length, r.filed.length], [0, 0]);

    f.clock.set('2026-12-01T06:00:00Z'); // P3: 14 days left; its ticket is in backlog
    r = runDeferralWatch(f.ctx);
    assert.equal(r.warnings.length, 1);
    assert.match(r.warnings[0], new RegExp(`P3 \\(ticket ${p3.id}, backlog\\) expires in 14 day\\(s\\), on 2026-12-15`));
    assert.equal(r.filed.length, 1);
    const [t] = raised(f.ctx);
    assert.deepEqual([t.priority, t.owner, t.status, t.type], ['P0', 'directory-engineer', 'ready', 'build']);
    assert.equal(t.meta.deferral_watch.key, `P3|${p3.id}|2026-12-15`);
    assert.match(t.title, /P3 deferral .* expires 2026-12-15/);
    assert.match(t.body, /never extends a deferral/);
    assert.equal(notices(f.ctx).length, 1);
    assert.match(notices(f.ctx)[0].title, /Deferral of P3 expires 2026-12-15/);
    assert.ok(readRecentEvents(f.ctx, 50).some((e) => /deferral watch: deferral of P3/.test(e.text)));

    // Idempotent: the same day, and the next day, add nothing (the warning still prints).
    r = runDeferralWatch(f.ctx);
    f.clock.set('2026-12-02T06:00:00Z');
    const r2 = runDeferralWatch(f.ctx);
    assert.deepEqual([r.filed.length, r2.filed.length, r2.warnings.length], [0, 0, 1]);
    assert.match(r2.skipped[0], new RegExp(`already filed as ${t.id}`));
    assert.deepEqual([raised(f.ctx).length, notices(f.ctx).length], [1, 1]);
    // Even once the raised ticket is done, the same deferral is never filed twice.
    setStatus(f.ctx, t.id, 'done');
    assert.equal(runDeferralWatch(f.ctx).filed.length, 0);

    assert.deepEqual(files(), before, 'the watch never edits the manifest or the ADR');
  } finally { f.cleanup(); }
});

test('a deferral whose ticket is moving is warned about but nothing is filed', () => {
  for (const status of ['in_progress', 'review', 'qa', 'done']) {
    const { f, p3 } = setup();
    try {
      setStatus(f.ctx, p3.id, status);
      f.clock.set('2026-12-10T06:00:00Z');
      const r = runDeferralWatch(f.ctx);
      assert.equal(r.warnings.length, 1, status);
      assert.deepEqual([r.filed.length, raised(f.ctx).length, notices(f.ctx).length], [0, 0, 0], status);
    } finally { f.cleanup(); }
  }
  for (const status of ['backlog', 'ready', 'blocked']) {
    const { f, p3 } = setup();
    try {
      setStatus(f.ctx, p3.id, status);
      f.clock.set('2026-12-15T23:00:00Z'); // the expiry day itself is still inside the window
      const r = runDeferralWatch(f.ctx);
      assert.equal(r.filed.length, 1, status);
      assert.match(r.warnings[0], /expires today/);
    } finally { f.cleanup(); }
  }
});

test('an expired deferral is left to fitness-profiles, which fails it; deferralWarnDays 0 switches the watch off', () => {
  const { f } = setup();
  try {
    f.clock.set('2026-12-16T01:00:00Z');
    const r = runDeferralWatch(f.ctx);
    assert.deepEqual([r.warnings.length, r.filed.length], [0, 0]);
  } finally { f.cleanup(); }
  const off = setup({ warnDays: 0 });
  try {
    off.f.clock.set('2026-12-10T06:00:00Z');
    const r = runDeferralWatch(off.f.ctx);
    assert.deepEqual([r.warnDays, r.warnings.length, r.filed.length], [0, 0, 0]);
  } finally { off.f.cleanup(); }
  const dflt = setup({ warnDays: undefined }); // absent means 14, like fitness-profiles
  try {
    dflt.f.clock.set('2026-12-01T06:00:00Z');
    assert.equal(runDeferralWatch(dflt.f.ctx).warnDays, 14);
  } finally { dflt.f.cleanup(); }
});

test('an expired deferral files nothing and the next one gets its own ticket for its own producer', () => {
  const { f, p3, msi } = setup();
  try {
    setStatus(f.ctx, p3.id, 'in_progress');
    f.clock.set('2027-01-20T06:00:00Z'); // P3 expired (fitness fails it), P2-msi 10 days left
    const r = runDeferralWatch(f.ctx);
    assert.equal(r.filed.length, 1);
    const [t] = raised(f.ctx);
    assert.equal(t.owner, 'devops-engineer');
    assert.equal(t.meta.deferral_watch.ticket, msi.id);
  } finally { f.cleanup(); }
});

test('the dispatcher runs the watch once per UTC day when enabled, and not at all when switched off', async () => {
  const { f } = setup({ config: (cfg) => { cfg.dispatcher.deferral_watch = { enabled: true }; } });
  try {
    const d = new Dispatcher(f.ctx);
    f.clock.set('2026-12-05T06:00:00Z');
    d.maybeWatchDeferrals();
    d.maybeWatchDeferrals();
    const warned = () => readRecentEvents(f.ctx, 200).filter((e) => /deferral watch: deferral of P3/.test(e.text)).length;
    assert.equal(warned(), 1, 'one pass per day');
    assert.equal(readDispatcherState(f.ctx).deferral_watch_day, '2026-12-05');
    assert.equal(raised(f.ctx).length, 1);
    f.clock.set('2026-12-06T06:00:00Z');
    d.maybeWatchDeferrals();
    assert.equal(warned(), 2, 'the next day warns again');
    assert.equal(raised(f.ctx).length, 1, 'and still files nothing new');
  } finally { f.cleanup(); }
  const off = setup();
  try {
    assert.equal(deferralWatchSettings(off.f.ctx.config).enabled, false);
    off.f.clock.set('2026-12-05T06:00:00Z');
    new Dispatcher(off.f.ctx).maybeWatchDeferrals();
    assert.equal(raised(off.f.ctx).length, 0);
  } finally { off.f.cleanup(); }
});

test('the live config switches the watch on and lets its tickets past hold_ready', () => {
  const cfg = JSON.parse(fs.readFileSync(new URL('../config.json', import.meta.url), 'utf8'));
  assert.equal(deferralWatchSettings(cfg).enabled, true);
  assert.ok(cfg.dispatcher.hold_ready_exempt_tags.includes(DEFERRAL_TAG));
});
