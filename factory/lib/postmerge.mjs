// Post-merge verification (T-2xxx, step 2 of the merge-queue throughput fix). Once `ci-fast` became
// the blocking pre-merge gate, the full `ci-full` suite moved here: it runs on `main` itself, after
// merges land, in a scratch worktree so it never touches the shared checkout. It reports only a
// finding `ci-full` did not already have the last time this ran — never a block, never a revert. The
// dispatcher decides when to call it (cooldown, "has main moved") and what to do with a report
// (an event, nothing else); this module only runs the command and does the finding diff.
import fs from 'node:fs';
import path from 'node:path';
import { FactoryError } from './errors.mjs';
import {
  addDetached, assertNotKilled, assertTreeIntact, dropWorktree, extractFindings, gateDir, gateEnv, halfWindowNote, killedJobs, newFindings, preMergeSettings, readLog,
  runLogged, runTag, scratchRoot, settleFullRun, stallMs,
} from './premerge.mjs';
import { learnReads } from './testreads.mjs';

const besidePgSlots = () => ({ ACTIVEDIQ_TEST_PG_POOL: 'main', ACTIVEDIQ_TEST_PG_MAX: process.env.ACTIVEDIQ_MAIN_PG_MAX || '6' });

export const POST_MERGE_VERIFY_DEFAULTS = Object.freeze({
  enabled: false,
  argv: ['make', '-k', 'ci-full'],
  timeout_minutes: 150,
  // How long to wait after one verify run ends before the next one may start, even if main moved
  // again in the meantime — a merge burst should not queue up a verify run per merge.
  // (T-2618: a verify only starts when no gate run is in flight and the sha has no gate baseline.)
  cooldown_minutes: 60,
  // A finding `main` did not have before is a regression nobody owns until someone is told. When on, the
  // dispatcher also opens one P0 ticket for it (never more than one open at a time); the board event
  // is posted either way. Off = the original notice-only behaviour.
  raise_ticket: false,
  // The rest matters while `pre_merge.affected_only` is on and this run is the safety net behind a partial gate.
  // Start it beside a gate run too (pre-screens pause while it runs). false: it waits for an idle gate, and once it has
  // waited `max_wait_minutes` no new gate run starts until it is done.
  beside_gate: false,
  max_wait_minutes: 240,
  // This many runs in a row without a verdict (timeout, killed job, hung), or this long without one while main moves:
  // the safety net cannot be relied on, so every merge runs the full command again until a run is green.
  max_no_verdict: 2,
  // A red run of a commit `main` still sits on is made this many more times (0: judged once).
  red_reruns: 1,
  max_unverified_hours: 24,
  // No full run of `main` starts before this time (an ISO date-time; null = no pause). It ends by itself, and
  // `max_unverified_hours` still counts meanwhile.
  paused_until: null,
  // Run it at this lower CPU priority (0 = as everything else).
  nice: 0,
});

/**
 * The effective settings (config.json `dispatcher.post_merge_verify` over the defaults).
 * @param {object} config
 */
export function postMergeVerifySettings(config) {
  const s = { ...POST_MERGE_VERIFY_DEFAULTS, ...(config.dispatcher?.post_merge_verify ?? {}) };
  if (!Array.isArray(s.argv) || !s.argv.length || s.argv.some((a) => typeof a !== 'string')) {
    throw new FactoryError('dispatcher.post_merge_verify.argv must be a non-empty array of strings');
  }
  if (typeof s.timeout_minutes !== 'number' || !(s.timeout_minutes > 0)) {
    throw new FactoryError('dispatcher.post_merge_verify.timeout_minutes must be a positive number');
  }
  if (!Number.isInteger(s.cooldown_minutes) || s.cooldown_minutes < 0) {
    throw new FactoryError('dispatcher.post_merge_verify.cooldown_minutes must be a whole number of at least 0');
  }
  if (typeof s.beside_gate !== 'boolean') throw new FactoryError('dispatcher.post_merge_verify.beside_gate must be true or false');
  for (const k of ['max_wait_minutes', 'max_no_verdict', 'max_unverified_hours', 'nice', 'red_reruns']) {
    if (!Number.isInteger(s[k]) || s[k] < (k === 'max_no_verdict' ? 1 : 0)) throw new FactoryError(`dispatcher.post_merge_verify.${k} must be a whole number${k === 'max_no_verdict' ? ' of at least 1' : ', 0 or more'}`);
  }
  if (s.paused_until !== null && !(typeof s.paused_until === 'string' && Number.isFinite(Date.parse(s.paused_until)))) {
    throw new FactoryError('dispatcher.post_merge_verify.paused_until must be null or an ISO date-time');
  }
  if (typeof s.raise_ticket !== 'boolean') {
    throw new FactoryError('dispatcher.post_merge_verify.raise_ticket must be true or false');
  }
  return s;
}

function knownFile(ctx) { return path.join(gateDir(ctx), 'postmerge-known.json'); }

/**
 * The sha and findings `runPostMergeVerify` last recorded, or null before it has ever run.
 * @param {object} ctx
 * @returns {{sha: string, findings: Map<string, number>}|null}
 */
export function readKnownFindings(ctx) {
  try {
    const raw = JSON.parse(fs.readFileSync(knownFile(ctx), 'utf8'));
    return { sha: raw.sha, findings: new Map(raw.findings) };
  } catch {
    return null;
  }
}

/**
 * Adopt a gate baseline of `sha` as its findings (T-2618): no run is made. Returns what a run would:
 * the findings the previous known set did not have.
 * @returns {{sha: string, previousSha: string|null, code: null, newFindings: string[], log: string}}
 */
export function adoptBaseline(ctx, sha, baseline) {
  const known = readKnownFindings(ctx);
  const fresh = known ? newFindings(known.findings, baseline.findings).map((f) => f.key) : [];
  writeKnownFindings(ctx, sha, baseline.findings);
  return { sha, previousSha: known?.sha ?? null, code: null, newFindings: fresh, log: baseline.log };
}

function writeKnownFindings(ctx, sha, findings) {
  const dir = gateDir(ctx);
  fs.mkdirSync(dir, { recursive: true });
  const file = knownFile(ctx);
  const tmp = `${file}.${runTag()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ sha, findings: [...findings] }));
  fs.renameSync(tmp, file);
}

/**
 * Run `ci-full` on `mainSha` in a scratch worktree and report the findings it did not have the last
 * time this ran (whatever sha that was). Always records this run's findings as the new "known" set
 * once it finishes, whether or not anything new showed up — so a reported finding is reported once,
 * not every run until someone fixes it, and a fix is not specially announced either: this is a
 * notice board, not a dashboard.
 *
 * Throws only when the run itself could not produce a verdict (timeout, stop, worktree failure); the
 * caller should treat that as "try again next time", the same as the pre-merge gate does.
 * @param {object} ctx
 * @param {object} settings
 * @param {string} mainSha
 * @param {{signal?: AbortSignal}} [opts]
 * @returns {Promise<{sha: string, previousSha: string|null, code: number, newFindings: string[], log: string}>}
 */
export async function runPostMergeVerify(base, settings, mainSha, { signal, guard = null } = {}) {
  // Beside a gate run, every command of this run (re-runs included) waits for PostgreSQL test slots of its own, fewer
  // than the gate's: the gate never queues behind it.
  const ctx = guard && settings.beside_gate ? { ...base, gateExtraEnv: { ...besidePgSlots(), ...base.gateExtraEnv } } : base;
  const run = runTag();
  const dir = path.join(scratchRoot(ctx), `verify-${mainSha.slice(0, 12)}-${run}`);
  const log = path.join(gateDir(ctx), `verify-${mainSha.slice(0, 12)}-${run}.log`);
  const identity = await addDetached(ctx, dir, mainSha);
  // `timeout_minutes` bounds the whole run, its re-runs included: with `beside_gate: false` merging waits for it.
  const limit = AbortSignal.timeout(Math.ceil(settings.timeout_minutes * 60_000));
  const until = signal ? AbortSignal.any([signal, limit]) : limit;
  const outOfTime = () => limit.aborted && !signal?.aborted;
  const timedOut = () => `post-merge verify: ${settings.argv.join(' ')} on ${mainSha.slice(0, 12)} timed out after ${settings.timeout_minutes} minutes`;
  try {
    // The gate's own Go build cache (T-2225): an entry evicted from the shared one mid-run would be reported
    // as a new finding on main, and `raise_ticket` turns that into a P0.
    const startedAt = new Date();
    const readsDir = guard ? `${dir}-reads` : null;
    if (readsDir) fs.mkdirSync(readsDir, { recursive: true });
    const argv = settings.nice ? ['nice', '-n', String(settings.nice), ...settings.argv] : settings.argv;
    const ran = await runLogged(argv, dir, log, {
      timeoutMs: settings.timeout_minutes * 60_000, signal: until, env: { ...gateEnv(ctx), ...(readsDir ? { TEST_READS_DIR: readsDir } : {}) }, timing: true,
      stallMs: stallMs(preMergeSettings(base.config)), onHalfWindow: halfWindowNote(ctx, 'the full run of main'),
    });
    if (ran.timedOut || (ran.aborted && outOfTime())) throw new FactoryError(`${timedOut()} (${log})`);
    if (ran.aborted) throw new FactoryError(`post-merge verify: the run on ${mainSha.slice(0, 12)} was stopped (${log})`);
    if (ran.stalled) throw new FactoryError(`post-merge verify: the run on ${mainSha.slice(0, 12)} was stopped as hung: ${ran.stallNote} (${log})`);
    assertTreeIntact(dir, identity, log);
    assertNotKilled(ran, `post-merge verify on ${mainSha.slice(0, 12)}`, log);
    const killed = killedJobs(readLog(log));
    // Recording a run with an unfinished job would report its findings as new the next time (and raise a ticket).
    if (killed.length) throw new FactoryError(`post-merge verify: ${killed.join(', ')} was killed by a signal on ${mainSha.slice(0, 12)}, so the run is not recorded (${log})`);
    if (guard) {
      const settled = await settleFullRun(ctx, { dir, sha: mainSha, argv: settings.argv, ran, log, accepted: guard.accepted, replace: guard.replace, startedAt, signal: until });
      const missed = await learnReads(ctx, dir, readsDir).catch((err) => [`(could not be recorded: ${err.message})`]);
      const previousSha = readKnownFindings(ctx)?.sha ?? null;
      writeKnownFindings(ctx, mainSha, settled.findings);
      return { sha: mainSha, previousSha, code: ran.code, newFindings: settled.fresh, findings: settled.findings, dropped: settled.dropped, missed, log };
    }
    const head = extractFindings(readLog(log), [fs.realpathSync(dir), dir]);
    const known = readKnownFindings(ctx);
    const fresh = known ? newFindings(known.findings, head).map((f) => f.key) : [];
    writeKnownFindings(ctx, mainSha, head);
    return { sha: mainSha, previousSha: known?.sha ?? null, code: ran.code, newFindings: fresh, log };
  } catch (err) {
    if (outOfTime() && !err.message.startsWith(timedOut())) throw new FactoryError(`${timedOut()} in all, re-runs included: ${err.message}`);
    throw err;
  } finally {
    await dropWorktree(ctx, dir);
    if (guard) fs.rmSync(`${dir}-reads`, { recursive: true, force: true });
  }
}
