// Deferral expiry watch (T-2593). ADR-0002 erratum E-3 lets an activation row of `fitness-profiles` carry a
// time-boxed deferral; on the day after its expiry the job fails on `main`. On 2026-11-30 three of them expired
// while their tickets were blocked and nobody noticed. Once a day this watch reads the deferrals in
// tools/fitness/profiles/manifest.json and, for each one that expires within `deferralWarnDays` (same manifest,
// default 14):
//   - logs a warning event naming the check, the ticket and the days left;
//   - when the deferral's ticket is not moving (not in_progress, review, qa or done), files ONE P0 ticket for the
//     owner the ADR's "Activation deferrals" table names (Producer column), plus a notice for the CEO. A ticket
//     carrying the same deferral key (check|ticket|expiry) in `meta.deferral_watch` means it was already filed,
//     whatever its status, so a second run files nothing.
// It only informs. It never edits the manifest or the ADR, never extends a deferral and never skips a check:
// an expired deferral fails `fitness-profiles` exactly as before. Only a dated amendment line in the ADR
// extends one (and that changes the key, so the new expiry is watched afresh).
import fs from 'node:fs';
import path from 'node:path';
import { appendEvent, listEntities } from './store.mjs';
import { createTicket } from './tickets.mjs';
import { createDecision } from './decisions.mjs';
import { loadAgents } from './agents.mjs';

export const DEFERRAL_WATCH_DEFAULTS = Object.freeze({ enabled: false, manifest: 'tools/fitness/profiles/manifest.json' });
export const DEFAULT_WARN_DAYS = 14; // mirrors DefaultDeferralWarnDays in tools/fitness/profiles/manifest.go
export const DEFERRAL_TAG = 'deferral-expiry';
/** A deferral's ticket in one of these is being worked; nothing is filed for it. */
export const MOVING = Object.freeze(['in_progress', 'review', 'qa', 'done']);
const FALLBACK_OWNER = 'factory-director';
const DAY = 86_400_000;
const DEFERRALS_HEADING = '**Activation deferrals**';

/** @param {object} config the factory config */
export function deferralWatchSettings(config) {
  return { ...DEFERRAL_WATCH_DEFAULTS, ...(config?.dispatcher?.deferral_watch ?? {}) };
}

/** Whole UTC days from `now` to the expiry date (0 on the expiry day; negative once expired); null if not a date. */
export function daysLeft(expires, now) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(expires ?? '')) return null;
  const exp = Date.parse(`${expires}T00:00:00Z`);
  if (Number.isNaN(exp) || new Date(exp).toISOString().slice(0, 10) !== expires) return null;
  const today = Date.parse(`${now.toISOString().slice(0, 10)}T00:00:00Z`);
  return Math.round((exp - today) / DAY);
}

/**
 * The rows of an ADR's "Activation deferrals" table: {check, ticket, expires, producer}. Columns 1 to 3 are the
 * ones `fitness-profiles` reads (activation.go deferralTable); column 5 names the producer.
 * @param {string} text
 */
export function parseDeferralTable(text) {
  const rows = [];
  let inside = false; let header = 0;
  for (const line of text.split('\n')) {
    const t = line.trim();
    if (!inside) { if (t.startsWith(DEFERRALS_HEADING)) inside = true; continue; }
    if (t.startsWith('|')) {
      header += 1;
      if (header <= 2) continue;
      const cells = t.replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
      if (cells.length >= 3) rows.push({ check: cells[0], ticket: cells[1], expires: cells[2], producer: cells[4] ?? '' });
    } else if (header > 0 && t !== '') break;
  }
  return rows;
}

/** The first role named in a Producer cell that is a known agent (any role-shaped word when `known` is empty). */
export function ownerFromProducer(producer, known = new Set()) {
  for (const m of String(producer ?? '').matchAll(/[a-z]+(?:-[a-z]+)+/g)) {
    if (!known.size || known.has(m[0])) return m[0];
  }
  return null;
}

/**
 * Read the deferrals from the profiles manifest and join each with its ADR row.
 * @returns {{warnDays: number, deferrals: Array<{check: string, ticket: string, expires: string, adr: string, owner: string|null, inAdr: boolean}>}}
 */
export function readDeferrals(root, manifestRel, known = new Set()) {
  const manifest = JSON.parse(fs.readFileSync(path.join(root, manifestRel), 'utf8'));
  const warnDays = Number.isInteger(manifest.deferralWarnDays) && manifest.deferralWarnDays >= 0 ? manifest.deferralWarnDays : DEFAULT_WARN_DAYS;
  const tables = new Map();
  const table = (adr) => {
    if (!tables.has(adr)) {
      let rows = [];
      if (adr && adr === path.basename(adr) && adr.endsWith('.md')) {
        try { rows = parseDeferralTable(fs.readFileSync(path.join(root, manifest.decisionsDir ?? '', adr), 'utf8')); } catch { rows = []; }
      }
      tables.set(adr, rows);
    }
    return tables.get(adr);
  };
  const deferrals = [];
  for (const row of manifest.activation ?? []) {
    const d = row.deferral;
    if (!d) continue;
    const adrRow = table(d.adr).find((r) => r.check === row.check && r.ticket === d.ticket && r.expires === d.expires);
    deferrals.push({ check: row.check, ticket: d.ticket, expires: d.expires, adr: d.adr, owner: adrRow ? ownerFromProducer(adrRow.producer, known) : null, inAdr: Boolean(adrRow) });
  }
  return { warnDays, deferrals };
}

export const deferralKey = (d) => `${d.check}|${d.ticket}|${d.expires}`;

/**
 * One pass of the watch. Returns what it saw and did; never throws for a single deferral.
 * @param {object} ctx
 * @param {{root?: string, manifest?: string, by?: string}} [opts]
 * @returns {{warnDays: number, warnings: string[], filed: Array<{ticket: string, notice: string, key: string}>, skipped: string[]}}
 */
export function runDeferralWatch(ctx, { root = ctx.root, manifest = DEFERRAL_WATCH_DEFAULTS.manifest, by = 'dispatcher' } = {}) {
  const known = new Set(loadAgents(ctx).keys());
  const { warnDays, deferrals } = readDeferrals(root, manifest, known);
  const out = { warnDays, warnings: [], filed: [], skipped: [] };
  if (warnDays === 0) return out; // switched off in the manifest
  const now = ctx.now();
  const tickets = new Map(listEntities(ctx, 'tickets').map((t) => [t.id, t]));
  for (const d of deferrals) {
    const left = daysLeft(d.expires, now);
    if (left === null || left < 0 || left > warnDays) continue; // malformed and expired ones fail fitness-profiles itself
    const key = deferralKey(d);
    const deferred = tickets.get(d.ticket);
    const status = deferred?.status ?? 'unknown';
    const when = left === 0 ? `expires today (${d.expires})` : `expires in ${left} day(s), on ${d.expires}`;
    const warning = `deferral of ${d.check} (ticket ${d.ticket}, ${status}) ${when}; ${warnDays}-day warning. On the day after, fitness-profiles fails on main.`;
    out.warnings.push(warning);
    appendEvent(ctx, { actor: by, kind: 'dispatcher', ticket: d.ticket, text: `⚠ deferral watch: ${warning}` });
    if (MOVING.includes(status)) { out.skipped.push(`${key}: ${d.ticket} is ${status}`); continue; }
    const already = [...tickets.values()].find((t) => t.meta?.deferral_watch?.key === key);
    if (already) { out.skipped.push(`${key}: already filed as ${already.id}`); continue; }
    const owner = d.owner ?? FALLBACK_OWNER;
    const ownerWhy = d.owner ? `the producer ${d.adr}'s "Activation deferrals" table names` : `no producer could be read from ${d.adr}'s table, so the factory director owns it`;
    const ticket = createTicket(ctx, {
      title: `${d.check} deferral (${d.ticket}) expires ${d.expires} and ${d.ticket} is ${status}`,
      type: 'build', owner, priority: 'P0', status: 'ready', tags: [DEFERRAL_TAG], epic: deferred?.epic ?? null, milestone: deferred?.milestone ?? null,
      summary: `The activation deferral of ${d.check} in tools/fitness/profiles/manifest.json expires on ${d.expires} (${left} day(s) left), and the ticket meant to retire it, ${d.ticket}, is ${status}. From ${d.expires} + 1 day, fitness-profiles fails on main. Owner: ${owner} (${ownerWhy}).`,
      body: `Raised by the deferral expiry watch (T-2593; factory/README.md, "Deferral expiry watch").\n\n`
        + `- Check: ${d.check}\n- Deferral ticket: ${d.ticket} (${status})\n- Expires: ${d.expires} (UTC)\n- Approved by: ${d.adr}, "Activation deferrals" table${d.inAdr ? '' : ' — NOT listed there, so fitness-profiles already refuses it'}\n\n`
        + `Either get ${d.ticket} moving so ${d.check}'s check lands (its row gets a command and the deferral leaves the manifest and the ADR table) before ${d.expires}, `
        + `or, if that cannot happen, have the ADR's owner file a dated amendment line in ${d.adr} with its reason. The watch never extends a deferral, and editing the date in the manifest alone extends nothing.`,
      acceptance: [
        `Before ${d.expires} ends (UTC), ${d.ticket} is in progress or further, or its check has landed and the ${d.check} deferral is gone from the manifest and the ADR table.`,
        `If the deferral must outlive ${d.expires}, ${d.adr} carries a dated amendment line with the reason and the new expiry, and the manifest matches it; no check is weakened or skipped.`,
      ],
      meta: { deferral_watch: { key, check: d.check, ticket: d.ticket, expires: d.expires, adr: d.adr } },
    }, by);
    const notice = createDecision(ctx, {
      kind: 'notice',
      title: `Deferral of ${d.check} expires ${d.expires} and ${d.ticket} is not moving`,
      question: `${d.check}'s activation deferral (${d.ticket}) expires on ${d.expires}, ${left} day(s) from now, and ${d.ticket} is ${status}. ${ticket.id} (P0, ${owner}) was raised to get it moving. Nothing is extended: if it does not land, fitness-profiles fails on main from the day after, unless ${d.adr} gains a dated amendment.`,
      context: warning,
    }, { by });
    appendEvent(ctx, { actor: by, kind: 'ticket', ticket: ticket.id, text: `${ticket.id} raised (P0, ${owner}) by the deferral watch: ${d.check} deferral ${d.ticket} expires ${d.expires} and ${d.ticket} is ${status}; notice ${notice.id}` });
    tickets.set(ticket.id, ticket);
    out.filed.push({ ticket: ticket.id, notice: notice.id, key });
  }
  return out;
}
