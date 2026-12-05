// The admission check (`pre_merge.admission`): before a finished code ticket may join a merge train, its branch merged
// with current `main` passes a few cheap checks of the pre-done check (`pre_done.checks`, picked by name and by the
// paths the merge changes). It is the pre-done machinery with state, slots and scratch worktrees of its own, at low
// CPU priority. For tickets finished before the pre-done check existed, or long before `main` reached its present
// state: one such ticket costs a whole train its run (2026-12-03). The merge gate still judges every train.
//
// A verdict holds for the branch commit it was made on, while `main` changes nothing the ticket touches (its files,
// their directories, build files; `lib/passcheck.mjs`) and for at most `max_age_hours`. A change elsewhere in `main`
// does not void it: that would check every waiting ticket again after every train.
import fs from 'node:fs';
import path from 'node:path';
import { FactoryError } from './errors.mjs';
import { git } from './git.mjs';
import { passBroken } from './passcheck.mjs';
import { preDoneSettings, runPreDone } from './predone.mjs';

export const ADMISSION_DEFAULTS = Object.freeze({
  // Names of `pre_done.checks`; only those the merge result's changed paths select are run.
  checks: [],
  // Checks of different tickets side by side; each ticket runs its own one after another.
  parallel: 2,
  // How far down the line: until this many tickets are admitted or being checked.
  lookahead: 16,
  budget_minutes: 9,
  nice: 15,
  env: {},
  max_age_hours: 12,
  // A check without a verdict (time limit, infrastructure) is made again this often, `retry_minutes` apart; after
  // that the ticket may go to the gate, alone.
  retries: 2,
  retry_minutes: 30,
  // How fast refused tickets go back to their owners (each one starts workers).
  reopen: Object.freeze({ per_hour: 4, max_open: 6 }),
  // An idle gate with fewer than `fill` admitted tickets waits up to `fill_wait_minutes` while checks are running.
  fill: 8,
  fill_wait_minutes: 10,
});

/** Tickets that go to the gate without the check: they exist to get through when something is wrong. */
export const bypassesAdmission = (ticket) => (ticket.tags ?? []).includes('gate-first');

const whole = (n, min) => Number.isInteger(n) && n >= min;

/** The effective settings (config.json `dispatcher.pre_merge.admission` over the defaults), or null when off. */
export function admissionSettings(config) {
  const given = config.dispatcher?.pre_merge?.admission ?? null;
  if (given === null) return null;
  const s = { ...ADMISSION_DEFAULTS, ...given, reopen: { ...ADMISSION_DEFAULTS.reopen, ...given.reopen } };
  const bad = (what) => { throw new FactoryError(`dispatcher.pre_merge.admission.${what}`); };
  if (!Array.isArray(s.checks) || !s.checks.length) bad('checks must name at least one of dispatcher.pre_done.checks');
  const known = new Set(preDoneSettings(config).checks.map((c) => c.name));
  const unknown = s.checks.filter((n) => !known.has(n));
  if (unknown.length) bad(`checks: ${unknown.join(', ')} not in dispatcher.pre_done.checks`);
  for (const k of ['parallel', 'lookahead']) if (!whole(s[k], 1)) bad(`${k} must be a whole number of at least 1`);
  for (const k of ['nice', 'retries', 'retry_minutes', 'fill', 'fill_wait_minutes']) if (!whole(s[k], 0)) bad(`${k} must be a whole number, 0 or more`);
  for (const k of ['budget_minutes', 'max_age_hours']) if (!(s[k] > 0)) bad(`${k} must be a number above 0`);
  for (const k of ['per_hour', 'max_open']) if (!whole(s.reopen[k], 0)) bad(`reopen.${k} must be a whole number, 0 or more`);
  return s;
}

/** Run the check on the ticket's branch merged with `main`. Writes nothing on the ticket and commits nothing. */
export function runAdmission(ctx, ticket, admission, { signal } = {}) {
  const pre = preDoneSettings(ctx.config);
  const checks = pre.checks.filter((c) => admission.checks.includes(c.name))
    .map(({ fix, ...c }) => ({ ...c, argv: admission.nice ? ['nice', '-n', String(admission.nice), ...c.argv] : c.argv }));
  const settings = { ...pre, checks, auto_fix: false, parallel: 1, max_concurrent: admission.parallel, budget_minutes: admission.budget_minutes, env: { ...pre.env, ...admission.env } };
  return runPreDone(ctx, ticket, { signal, settings, area: 'admission', record: false });
}

const file = (ctx) => path.join(ctx.stateDir, 'admission.json');

/** `{ticket id: {state, head, main, at, count, report}}`. An unreadable file is empty: the checks are made again. */
export function readAdmission(ctx) {
  try { return JSON.parse(fs.readFileSync(file(ctx), 'utf8')); } catch { return {}; }
}

function save(ctx, id, entry) {
  const all = { ...readAdmission(ctx), [id]: entry };
  const tmp = `${file(ctx)}.${process.pid}.tmp`;
  fs.mkdirSync(ctx.stateDir, { recursive: true });
  fs.writeFileSync(tmp, JSON.stringify(all, null, 1));
  fs.renameSync(tmp, file(ctx));
  return entry;
}

/** Keep the result of a check made on `{head, main}` with `on.checks`. */
export function recordAdmission(ctx, id, on, result) {
  const state = result.state === 'skip' ? 'pass' : result.state;
  const before = readAdmission(ctx)[id];
  const count = state === 'incomplete' ? (before?.state === 'incomplete' && before.head === on.head ? before.count : 0) + 1 : 0;
  return save(ctx, id, { state, ...on, at: ctx.now().toISOString(), count, ...(state === 'pass' ? {} : { report: String(result.report ?? '').slice(0, 5000) }) });
}

const names = async (ctx, range) => {
  const r = await git(ctx.root, ['diff', '--name-only', '--no-renames', range]);
  return r.code === 0 ? r.stdout.split('\n').filter(Boolean) : null;
};

/** Whether `main` moving from `entry.main` to `main` leaves the verdict. */
async function stillHolds(ctx, entry, main) {
  if (entry.main === main) return true;
  const changed = await names(ctx, `${entry.main}..${main}`);
  const files = await names(ctx, `${main}...${entry.head}`);
  return Boolean(changed && files) && !passBroken(changed, { files, depends: [] });
}

/**
 * Where a finished ticket stands, for its branch commit `head` and `main`: `admitted`, `refused`, `solo` (no verdict
 * can be had: the gate alone), `wait` (no verdict, tried again later) or `due`.
 * @returns {Promise<{state: string, entry?: object}>}
 */
export async function admissionStatus(ctx, admission, ticket, head, main) {
  if (!head) return { state: 'wait' };
  let entry = readAdmission(ctx)[ticket.id];
  // A pre-done pass of this very commit is the same check and more.
  const pre = ticket.pre_done;
  const passed = pre?.state === 'pass' && pre.head === head && pre.main ? { state: 'pass', head, main: pre.main, at: pre.at, count: 0, checks: admission.checks } : null;
  if (entry?.head !== head || (passed && Date.parse(passed.at) > Date.parse(entry.at))) entry = passed;
  if (!entry) return { state: 'due' };
  // A pass says nothing about a check added to the list since it was made.
  if (entry.state === 'pass' && !admission.checks.every((c) => entry.checks?.includes(c))) return { state: 'due', entry };
  const age = ctx.now().getTime() - Date.parse(entry.at);
  if (entry.state === 'incomplete') {
    if (entry.count > admission.retries) return { state: age < admission.max_age_hours * 3_600_000 ? 'solo' : 'due', entry };
    return { state: age < admission.retry_minutes * 60_000 ? 'wait' : 'due', entry };
  }
  if (!(age < admission.max_age_hours * 3_600_000) || !await stillHolds(ctx, entry, main)) return { state: 'due', entry };
  const kept = readAdmission(ctx)[ticket.id];
  if (entry.main !== main || kept?.head !== head || kept.at !== entry.at) save(ctx, ticket.id, { ...entry, main });
  return { state: entry.state === 'pass' ? 'admitted' : 'refused', entry };
}
