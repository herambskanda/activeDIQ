// The full run of `main` behind the affected-only gate (ADR-0012 amendment A1): what its result, or the lack of one,
// means for the gate. The rule is fail closed: unless a recent full run of `main` shows nothing the last green one did
// not have, every merge runs the full command again.
//
//   green        no finding beyond the accepted ones: they are the accepted ones from now on; a fallback ends
//   new finding  seen twice: fallback, and a P0 ticket naming the merges since the last green run; while `main` stays
//                on that commit it is run `red_reruns` more times, so a flaky run does not keep the fallback
//   no verdict   timeout, killed job, hung, broken run: nothing is accepted or blamed; after `max_no_verdict` in a row,
//                or `max_unverified_hours` without any verdict while main moves: fallback, and an action for the CEO
//
// A run stopped by a stop or restart request counts as nothing.
import { createAction } from './items.mjs';
import { appendEvent, listEntities } from './store.mjs';
import { git } from './git.mjs';
import { readAffectedState, updateAffectedState } from './affectedstate.mjs';
import { readKnownFindings } from './postmerge.mjs';
import { newFindings } from './premerge.mjs';

const say = (ctx, text) => appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text });
const short = (sha) => sha.slice(0, 12);
// A fallback for a red run (it names a ticket, or null) of this very commit. One saved before `redRuns` was counts as 1.
const sameRed = (fallback, sha) => Boolean(sha) && fallback?.sha === sha && 'ticket' in fallback;
const redRunsOf = (fallback, sha) => (sameRed(fallback, sha) ? fallback.redRuns ?? 1 : 0);

/** Whether `main` at `sha` was red and is to be run once more (`post_merge_verify.red_reruns`). */
export function redRerunDue(ctx, settings, sha) {
  const runs = redRunsOf(readAffectedState(ctx).fallback, sha);
  return runs > 0 && runs <= settings.red_reruns;
}

/**
 * What a full run is judged against: the findings of the last green one. The first time, those the post-merge check
 * already knew (saved at once, so that a red first run cannot become accepted); with neither, null.
 */
export function guardFor(ctx) {
  let { green } = readAffectedState(ctx);
  if (!green) {
    const known = readKnownFindings(ctx);
    if (known) green = updateAffectedState(ctx, (s) => { s.green = { sha: known.sha, findings: [...known.findings] }; }).green;
  }
  return { accepted: green ? new Map(green.findings) : null, since: green?.sha ?? null };
}

function fallBack(ctx, reason, extra = {}) {
  const was = readAffectedState(ctx).fallback;
  const kept = sameRed(was, extra.sha) ? { ticket: was.ticket, redRuns: was.redRuns } : {};
  updateAffectedState(ctx, (s) => { s.fallback = { since: was?.since ?? ctx.now().toISOString(), reason, ...kept, ...extra }; });
  if (!was) say(ctx, `affected-only gate off: every merge now runs the full gate, because ${reason}. It comes back when a full run of ${ctx.config.dispatcher.main_branch} is green.`);
}

function tellCeo(ctx, title, detail) {
  if (listEntities(ctx, 'actions').some((a) => a.title === title && a.status !== 'done')) return;
  try {
    createAction(ctx, { title, detail, why: 'Merging runs the full gate (slow) until a full run of main is green; if it cannot get one, a person has to look.', by: 'dispatcher' });
  } catch { /* the event is the signal */ }
}

/**
 * A full run of `main` at `sha` has a verdict.
 * @param {{findings: Map<string, number>, log: string}} result
 * @param {(result: object, merged: string[]) => string|undefined} raise opens (or names) the P0 ticket
 */
export async function fullRunJudged(ctx, settings, sha, result, guard, raise) {
  const accepted = guard.accepted ?? result.findings;
  const fresh = newFindings(accepted, result.findings).map((f) => f.key);
  if (guard.accepted === null) say(ctx, `affected-only gate: the first full run of main (${short(sha)}) has ${result.findings.size} finding(s); with no earlier run to compare with they are the accepted ones. ${result.log}`);
  if (!fresh.length) {
    const was = readAffectedState(ctx).fallback;
    updateAffectedState(ctx, (s) => { Object.assign(s, { green: { sha, ts: ctx.now().toISOString(), findings: [...result.findings] }, fallback: null, noVerdict: 0, unverifiedSince: null }); });
    say(ctx, `post-merge: the full run of ${short(sha)} shows nothing the last green one did not have${result.dropped?.length ? ` (${result.dropped.length} finding(s) did not reproduce)` : ''}${was ? '; the affected-only gate is on again' : ''}. ${result.log}`);
    return;
  }
  let merged = [];
  if (guard.since) {
    const log = await git(ctx.root, ['log', '--first-parent', '--oneline', `${guard.since}..${sha}`]);
    if (log.code === 0) merged = log.stdout.trim().split('\n').filter(Boolean);
  }
  say(ctx, `⚠ post-merge: the full run of ${short(sha)} shows ${fresh.length} new finding(s), twice: ${fresh.slice(0, 8).join('; ')}. Landed since the last green run: ${merged.join(' | ') || '(not known)'}. Log: ${result.log}`);
  const ticket = settings.raise_ticket ? await raise({ ...result, newFindings: fresh }, merged) : undefined;
  const redRuns = redRunsOf(readAffectedState(ctx).fallback, sha) + 1;
  updateAffectedState(ctx, (s) => { s.noVerdict = 0; s.unverifiedSince = null; });
  fallBack(ctx, `the full run of main at ${short(sha)} shows ${fresh.length} new finding(s)${ticket ? ` (${ticket})` : ''}`, { sha, ticket: ticket ?? null, redRuns });
  say(ctx, redRuns <= settings.red_reruns
    ? `post-merge: ${short(sha)} was red ${redRuns} time(s); one more full run of this commit follows after the cooldown, in case it was flaky`
    : `post-merge: ${short(sha)} was red ${redRuns} time(s); no further full run of this commit. The affected-only gate comes back with a green full run of a later commit on ${ctx.config.dispatcher.main_branch}`);
}

/** A full run ended without a result. */
export function fullRunNoVerdict(ctx, settings, sha, err, now) {
  const { noVerdict } = updateAffectedState(ctx, (s) => { s.noVerdict += 1; s.noVerdictAt = new Date(now).toISOString(); s.unverifiedSince ??= new Date(now).toISOString(); });
  const why = String(err.message).slice(0, 600);
  say(ctx, `post-merge: the full run of ${short(sha)} gave no result (${noVerdict} in a row): ${why}`);
  if (noVerdict < settings.max_no_verdict) return;
  fallBack(ctx, `the full run of main ended without a result ${noVerdict} times in a row`, { sha });
  tellCeo(ctx, 'The full run of main cannot finish', `${noVerdict} runs in a row ended without a result. Last: ${why}`);
}

/**
 * Note since when `main` has been ahead of the last full run. Past `max_unverified_hours`: fallback.
 * @returns {boolean} whether it is overdue (`max_wait_minutes`)
 */
export function watchUnverified(ctx, settings, unverified, now) {
  let state = readAffectedState(ctx);
  if (!unverified) {
    if (state.unverifiedSince) updateAffectedState(ctx, (s) => { s.unverifiedSince = null; });
    return false;
  }
  if (!state.unverifiedSince) state = updateAffectedState(ctx, (s) => { s.unverifiedSince = new Date(now).toISOString(); });
  const minutes = (now - Date.parse(state.unverifiedSince)) / 60_000;
  if (settings.max_unverified_hours && minutes > settings.max_unverified_hours * 60 && !state.fallback) {
    fallBack(ctx, `main has had no finished full run for ${settings.max_unverified_hours} hours`);
    tellCeo(ctx, 'The full run of main is not happening', `main has been ahead of the last finished full run since ${state.unverifiedSince}.`);
  }
  return minutes >= settings.max_wait_minutes;
}

/**
 * `beside_gate: false`: whether a full run that is wanted claims the next turn, so that no new gate run starts before it.
 * It does when it is overdue (`max_wait_minutes`) or is the second run of a red commit. Once `max_no_verdict` runs in a
 * row ended without a result the full gate protects `main`, and a run that cannot finish claims a turn only
 * `max_wait_minutes` after the last attempt ended.
 */
export function claimsTurn(ctx, settings, { overdue, again, now }) {
  if (!overdue && !again) return false;
  const { noVerdict, noVerdictAt } = readAffectedState(ctx);
  if (noVerdict < settings.max_no_verdict || !noVerdictAt) return true;
  return now - Date.parse(noVerdictAt) >= settings.max_wait_minutes * 60_000;
}

/** Whether `main` has gone unverified for twice `max_wait_minutes`: even the gate run chain in flight is cut short. */
export function waitedTwice(ctx, settings, now) {
  const { unverifiedSince } = readAffectedState(ctx);
  return Boolean(unverifiedSince) && now - Date.parse(unverifiedSince) >= 2 * settings.max_wait_minutes * 60_000;
}
