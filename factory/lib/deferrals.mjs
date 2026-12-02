// Deferral expiry watch. tools/fitness/profiles/manifest.json holds activation-table rows with a dated deferral
// (`"deferral": {"ticket", "expires", "adr"}`, `"command": []`): the check may stay unbuilt until the date, and `make
// fitness-profiles` fails the day after. When the tickets named by three such rows were cancelled nobody built the checks and
// main turned red at midnight UTC. This watch files ONE open CEO action per deferral per level, before the cliff:
//   d21 / d7 / d2   21, 7 and 2 days before expiry (only the tightest level reached is filed: a pass that first sees 5 days left files d7)
//   ticket          at once, when the named ticket is cancelled or missing, or still in backlog with under 21 days left
//   expired         once, when the date has passed and the check still has no command
// It never extends a deferral and never edits the manifest or the ADR: the action says what a person must do. What was alerted
// is kept in `state/deferral-watch.json` so a restart does not alert twice. Dates are compared in UTC.
import path from 'node:path';
import { git } from './git.mjs';
import { unmergedBranches } from './worktree.mjs';
import { createAction } from './items.mjs';
import { appendEvent, listEntities, readJson, writeJsonAtomic } from './store.mjs';

export const MANIFEST_PATH = 'tools/fitness/profiles/manifest.json';
export const WATCH_EVERY_MS = 3_600_000; // at most once an hour
export const LEVEL_DAYS = { d21: 21, d7: 7, d2: 2 };
const DAY_MS = 86_400_000;
const stateFile = (ctx) => path.join(ctx.stateDir, 'deferral-watch.json');
const memory = new Map(); // state dir → state, only while the file cannot be written

/**
 * Every row with a non-empty deferral, wherever it sits in the manifest.
 * @param {string} text manifest.json content
 * @returns {{entries: {check: string, ticket: string, expires: string, adr: string, hasCommand: boolean}[], problems: string[]}}
 * @throws on JSON that does not parse
 */
export function parseDeferrals(text) {
  const root = JSON.parse(text);
  const entries = []; const problems = [];
  const walk = (node) => {
    if (Array.isArray(node)) return node.forEach(walk);
    if (!node || typeof node !== 'object') return;
    const d = node.deferral;
    if (d && typeof d === 'object' && !Array.isArray(d) && Object.keys(d).length > 0) {
      const check = String(node.check ?? '?');
      const valid = typeof d.ticket === 'string' && /^T-\d+$/.test(d.ticket) && typeof d.expires === 'string'
        && /^\d{4}-\d{2}-\d{2}$/.test(d.expires) && new Date(`${d.expires}T00:00:00Z`).toISOString().startsWith(d.expires);
      if (valid) entries.push({ check, ticket: d.ticket, expires: d.expires, adr: String(d.adr ?? ''), hasCommand: Array.isArray(node.command) && node.command.length > 0 });
      else problems.push(`${check}: deferral needs a ticket (T-n) and a real expires date (YYYY-MM-DD), got ${JSON.stringify(d)}`);
    }
    Object.values(node).forEach(walk);
  };
  walk(root);
  return { entries, problems };
}

/** Whole UTC days from `now`'s UTC date to the expiry date (0 on the last good day, negative once expired). */
export function daysUntil(expires, now) {
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return Math.round((Date.parse(`${expires}T00:00:00Z`) - today) / DAY_MS);
}

/**
 * What state the named ticket is in: 'open' (ready, in progress, review, qa, blocked, or done but not on main),
 * 'merged' (done and on main), 'backlog', 'cancelled' or 'missing'.
 */
export function ticketState(ticket, unmerged) {
  if (!ticket) return 'missing';
  if (ticket.status === 'cancelled') return 'cancelled';
  if (ticket.status === 'backlog') return 'backlog';
  if (ticket.status === 'done') return unmerged.has(ticket.id) ? 'open' : 'merged';
  return 'open';
}

const bucket = (days) => (days <= LEVEL_DAYS.d2 ? 'd2' : days <= LEVEL_DAYS.d7 ? 'd7' : days <= LEVEL_DAYS.d21 ? 'd21' : null);
const TODO = 'A person must either build the check (give the row a command, and tell the ticket owner) or file a dated amendment to ADR-0002 (knowledge/development/decisions/0002-deployment-model.md) with the reason and a new expires date. The factory never extends a deferral and never edits the manifest or the ADR.';

/**
 * Decide which alerts are due. Pure.
 * @param {{check: string, ticket: string, expires: string, adr: string, hasCommand: boolean}[]} entries
 * @param {{tickets: Map<string, object>, unmerged: Set<string>, now: Date, alerted?: Record<string, string>}} input
 * @returns {{key: string, level: string, title: string, detail: string, why: string}[]}
 */
export function dueAlerts(entries, { tickets, unmerged, now, alerted = {} }) {
  const out = [];
  for (const e of entries) {
    const days = daysUntil(e.expires, now);
    const base = `${e.check}|${e.expires}|${e.ticket}`;
    const label = `${e.check} deferral (${e.expires}, ${e.ticket})`;
    const add = (level, title, why) => {
      const key = `${base}|${level}`;
      if (!alerted[key]) out.push({ key, level, title, detail: `${e.check} is deferred to ${e.expires} by ${e.adr || 'its ADR'}, ticket ${e.ticket}. ${why} ${TODO}`, why });
    };
    if (days < 0) {
      if (!e.hasCommand) add('expired', `${label} EXPIRED with no command: fitness-profiles fails and main is red`, `The date passed ${-days} day(s) ago and the row still has "command": [].`);
      continue;
    }
    if (e.hasCommand) continue; // the check was built: nothing left to watch
    const state = ticketState(tickets.get(e.ticket), unmerged);
    if (state === 'merged') continue;
    const reason = { cancelled: 'is CANCELLED', missing: 'does not EXIST', backlog: 'is still in BACKLOG', open: '' }[state];
    if (state === 'cancelled' || state === 'missing' || (state === 'backlog' && days < LEVEL_DAYS.d21)) {
      add('ticket', `${label}: ticket ${e.ticket} ${reason}, nobody will build the check (${days} day(s) left)`, `The named ticket ${reason}, with ${days} day(s) left.`);
    }
    const level = bucket(days);
    if (level) {
      add(level, `${label} expires in ${days} day(s)`, `${days} day(s) left; the ticket is ${state === 'open' ? 'open' : state}.`);
    }
  }
  return out;
}

function loadState(ctx) {
  let saved = null;
  try { saved = readJson(stateFile(ctx)); } catch { saved = null; }
  if (!saved) saved = memory.get(ctx.stateDir) ?? null;
  return { alerted: { ...(saved?.alerted ?? {}) }, lastProblem: typeof saved?.lastProblem === 'string' ? saved.lastProblem : null };
}
function saveState(ctx, state) {
  try { writeJsonAtomic(stateFile(ctx), state); memory.delete(ctx.stateDir); } catch { memory.set(ctx.stateDir, state); }
}

/** The manifest text on the main branch; null when the repo or file is not there (nothing to watch). */
export async function readManifestFromMain(ctx) {
  const main = ctx.config.dispatcher.main_branch;
  const r = await git(ctx.root, ['show', `${main}:${MANIFEST_PATH}`]);
  if (r.code === 0) return r.stdout;
  if (/does not exist|exists on disk, but not in|not a git repository|unknown revision|bad revision|invalid object name|ambiguous argument/i.test(r.stderr)) return null;
  throw new Error(`git show ${main}:${MANIFEST_PATH} failed: ${r.stderr.trim().slice(0, 200)}`);
}

/**
 * One watch pass: read the manifest, file the alerts that are due and not yet filed, remember them. Never throws.
 * @param {object} ctx
 * @param {{readManifest?: (ctx: object) => Promise<string|null>, unmergedOf?: (ctx: object, ids: string[]) => Promise<Set<string>>, tickets?: object[]}} [deps]
 * @returns {Promise<{filed: string[], problem: string|null}>}
 */
export async function runDeferralWatch(ctx, { readManifest = readManifestFromMain, unmergedOf = unmergedBranches, tickets } = {}) {
  const state = loadState(ctx);
  const report = (message) => {
    if (state.lastProblem === message) return;
    state.lastProblem = message; saveState(ctx, state);
    appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `deferral watch: ${message}` });
  };
  try {
    const text = await readManifest(ctx);
    if (text === null) return { filed: [], problem: null };
    let parsed;
    try { parsed = parseDeferrals(text); } catch (err) { report(`${MANIFEST_PATH} is not valid JSON, deferrals are NOT being watched: ${err.message}`); return { filed: [], problem: 'bad manifest' }; }
    const problem = parsed.problems.length ? `${parsed.problems.length} deferral(s) in ${MANIFEST_PATH} cannot be watched: ${parsed.problems.join(' | ')}` : null;
    if (problem) report(problem); else if (state.lastProblem) { state.lastProblem = null; saveState(ctx, state); }
    const all = tickets ?? listEntities(ctx, 'tickets');
    const done = all.filter((t) => t.status === 'done').map((t) => t.id);
    const unmerged = done.length && unmergedOf ? await unmergedOf(ctx, done) : new Set();
    const due = dueAlerts(parsed.entries, { tickets: new Map(all.map((t) => [t.id, t])), unmerged, now: ctx.now(), alerted: state.alerted });
    const filed = [];
    for (const a of due) {
      const action = createAction(ctx, { title: a.title, detail: a.detail, why: a.why, by: 'dispatcher' });
      state.alerted[a.key] = action.id;
      saveState(ctx, state);
      filed.push(a.key);
    }
    return { filed, problem };
  } catch (err) {
    try { report(`pass failed: ${err.message}`); } catch { /* the event log itself is failing */ }
    return { filed: [], problem: err.message };
  }
}
