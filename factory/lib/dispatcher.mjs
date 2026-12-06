// The dispatcher: a deterministic loop that reaps finished workers, applies advisory defaults,
// merges finished code tickets and launches new workers into free slots. It never calls a model and
// never crashes on one bad file or one failed worker: every step is guarded and reported once.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  appendEvent, drainBadFiles, getEntity, listEntities, listRecentRuns, localDate, newRunId, nowIso,
  pidAlive, putEntity, readControl, readDispatcherState, readMergeDrain, readRange, readRateLimitSignal, readTail, reloadConfig,
  updateDispatcherState, updateEntity,
  readRecentEvents,
} from './store.mjs';
import { FactoryError } from './errors.mjs';
import { loadAgents } from './agents.mjs';
import { checkLaunchPolicy } from './policy.mjs';
import { isCodeType } from './flows.mjs';
import { LogScanner, detectConnectivityError, detectRateLimit, resultKeyword } from './runlog.mjs';
import { deferralWatchSettings, runDeferralWatch } from './deferralwatch.mjs';
import { claimTicket, createTicket, doneDependencies, indexById, blockTicket, holdForDecision, reopenTicket, setTicketLinks } from './tickets.mjs';
import { createAction } from './items.mjs';
import { NO_VERDICT_ESCALATE_AT, clearNoVerdict, noteNoVerdict } from './gatestreak.mjs';
import { applyAdvisoryDefaults, createDecision } from './decisions.mjs';
import { pollAdvisories } from './advisories.mjs';
import { applyNoProgress } from './escalation.mjs';
import { buildPrompt } from './prompt.mjs';
import { buildWorkerArgs, launchWorker, runFiles, signalPid } from './launcher.mjs';
import { groupAlive, signalGroup } from './procgroup.mjs';
import { reapHarnessContainers } from './harness.mjs';
import {
  branchName, branchesAheadOfMain, cleanupWorktree, ensureWorktree, landedCommit, mergeTicket, repoState, unmergedBranches, usesSharedCheckout,
} from './worktree.mjs';
import { candidateKey, launchGate, selectCandidates } from './candidates.mjs';
import { setting } from './settings.mjs';
import { EMBARGO_TAG, GATE_FIRST_TAG, PARKED_TAG, mergeHold, orderDoneQueue } from './mergequeue.mjs';
import { preDoneSettings } from './predone.mjs';
import { claimsTurn, fullRunJudged, fullRunNoVerdict, guardFor, redRerunDue, waitedTwice, watchUnverified } from './safetynet.mjs';
import { mainRedCoverage } from './mainred.mjs';
import { admissionSettings, admissionStatus, bypassesAdmission, recordAdmission, runAdmission } from './admission.mjs';
import { applyMigrationRenumber, blockedNote, completeBaselineFor, extractFindings, lightEnv, outputOfFailedTarget, preMergeSettings, readLog, runPreMergeTrain, shownArgv, splitTrain, unreadMove } from './premerge.mjs';
import { adoptBaseline, postMergeVerifySettings, readKnownFindings, runPostMergeVerify } from './postmerge.mjs';
import { git } from './git.mjs';
import { loadPassMeta, loadPrescreenPass, savePrescreenPass } from './prescreenpass.mjs';
import { parseDepends, passBroken } from './passcheck.mjs';
import { diskCleanupSettings, lastCleanupMs, runDiskCleanup } from './diskcleanup.mjs';
import { clashCandidates, diffAddsDeclaration, packageDetails, planDrop, scopeTriage } from './culprit.mjs';
import { effectiveTrainSize, mustGoAlone, verdictHistory } from './trainsize.mjs';
import { trainCap } from './affectedtrain.mjs';
import { inChild } from './affected.mjs';
import { readAffectedState, readLearned } from './affectedstate.mjs';
import { reopenSlots } from './conflicthold.mjs';
import { recordShadowSkip, runShadowGate, shadowGateSettings } from './shadowgate.mjs';
import {
  awaitPredecessor, awaitSuccessor, factoryChange, mainSha, shortSha, spawnSuccessor, stopStaleGateChildren,
} from './reload.mjs';
import { restartBoard } from './lifecycle.mjs';
import { acquireDispatcherLock, liveLockOwner } from './singleton.mjs';

/** How often the daemon looks for orphaned harness containers. */
const HARNESS_SWEEP_MS = 5 * 60_000;

export { selectCandidates, launchGate } from './candidates.mjs';

/**
 * Free bytes available to an unprivileged user on the volume holding `dir`, or null if unknown.
 * Workers fill the disk (build caches, swap); the launch gate stops new runs below
 * `dispatcher.min_free_disk_gb` instead of letting the dispatcher die on ENOSPC.
 * @param {string} dir
 * @returns {number|null}
 */
/** At most this many conflicting tickets are reopened in one merge pass, so a long run of them cannot start a burst of reworks. */
const MAX_PRESCREEN_FAILURES = 3;
const MAX_CONFLICT_REOPENS_PER_PASS = 5;
const INTERACTION_HOLD_HOURS = 12; // a held ticket never waits longer than this for the ticket it clashes with
const MAX_INTERACTION_REQUEUES = 2; // holds for a clash with another member before the next one counts as a gate strike

export function diskFreeBytes(dir) {
  try {
    const st = fs.statfsSync(dir);
    return st.bavail * st.bsize;
  } catch {
    return null;
  }
}

const FACTORY_BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'factory');
const READ_CHUNK = 4 * 1024 * 1024;
const NO_PID_GRACE_MS = 30_000;

/**
 * Snapshot of everything `selectCandidates` needs.
 * @param {object} ctx
 */
export function loadState(ctx) {
  return {
    tickets: listEntities(ctx, 'tickets'),
    decisions: listEntities(ctx, 'decisions'),
    feedback: listEntities(ctx, 'feedback'),
    runs: listRecentRuns(ctx, 200),
    control: readControl(ctx),
    dispatcher: readDispatcherState(ctx),
  };
}

/**
 * `loadState` plus the one thing only git knows: which done dependencies of ready tickets have a
 * branch not yet on main (T-1266). Asks git only about those dependencies.
 * @param {object} ctx
 */
export async function loadStateWithMerges(ctx) {
  const state = loadState(ctx);
  const ready = state.tickets.filter((t) => t.status === 'ready');
  state.unmerged = await unmergedBranches(ctx, doneDependencies(ready, indexById(state.tickets)));
  return state;
}

function madeProgress(snapshot, ticket) {
  return ticket.status !== snapshot.status
    || (ticket.stage_role ?? null) !== (snapshot.stage_role ?? null)
    || (ticket.handoff?.latest ?? null) !== (snapshot.handoff_latest ?? null);
}

/**
 * A run that ended without moving its ticket because the pre-done check could not finish (a time limit,
 * no free slot, infrastructure) is not the ticket's failure: no attempt and no escalation. After
 * `pre_done.free_incomplete_runs` of them on one branch commit the ticket is blocked, so it cannot loop.
 */
function applyUnfinishedCheck(ctx, ticket) {
  const { free_incomplete_runs: free } = preDoneSettings(ctx.config);
  if (ticket.pre_done.count <= free) return `; pre-done check could not finish (${ticket.pre_done.count}), no attempt counted`;
  blockTicket(ctx, ticket.id, 'dispatcher', `the pre-done check could not finish ${ticket.pre_done.count} times on this commit (time limit, no free slot or infrastructure; no strike). Fix the cause named in the factory note, then unblock`);
  return '; pre-done check could not finish too often → blocked';
}

const kTokens = (n) => `${Math.round((n ?? 0) / 1000)}k`;

/** The dispatcher. Create one per process; call {@link Dispatcher#run}. */
const EMBARGO_REASON = 'tagged embargoed — held until fix day; remove the tag to merge (security-disclosure runbook §6)';
const PARKED_REASON = 'parked — started while the merge queue clears; it merges when dispatcher.park_new_work is switched off';

export class Dispatcher {
  /**
   * @param {object} ctx
   * @param {{spawnWorker?: typeof launchWorker, reload?: object}} [opts] spawnWorker and the reload
   *   steps (spawnSuccessor, restartBoard, readyTimeoutMs, bin) are injectable for tests
   */
  constructor(ctx, { spawnWorker = launchWorker, reload = {} } = {}) {
    this.ctx = ctx;
    this.spawnWorker = spawnWorker;
    this.reloadSteps = {
      bin: FACTORY_BIN, spawnSuccessor, restartBoard, readyTimeoutMs: 20_000, ...reload,
    };
    this.codeSha = null; // the main commit whose factory code this process has loaded
    this.restartRequested = false; // `factory restart` (SIGUSR2): reload now, aborting a gate in flight
    this.dirtyRetryMs = 60_000; // how often a passed gate re-checks a dirty main checkout
    this.dirtyAlertAfter = 10; // consecutive dirty checks before an action item is filed (once per streak)
    this.dirtyStreaks = new Map(); // blocked-merge streaks by lane (ticket ids joined) or ungated ticket
    this.reloaded = false; // handed over to a successor: exit without stopping workers
    this.active = new Map(); // runId → run record (running)
    this.children = new Map(); // runId → { child, exit } for workers this process started
    this.tails = new Map(); // runId → { scanner, offset, dirty, persistedAt }
    this.killing = new Map(); // runId → { reason, at, killed }
    this.reported = new Map(); // dedupe key → last text
    this.shared = true;
    this.adopted = false;
    this.daemon = false;
    this.ticking = false;
    this.stopping = false;
    this.forceStop = false;
    this.requestTick = false;
    this.lastTick = 0;
    this.lastHeartbeat = 0;
    this.lastHarnessSweep = 0;
    this.wake = null;
    this.gateLanes = []; // pre-merge gates + merge(s) in flight, each { ids, abort, run } (T-1297, T-2210: up to pre_merge.concurrency at once)
    this.mergeLock = Promise.resolve(); // serializes real merges into ctx.root across lanes (T-2210): git allows only one merge in progress at a time
    this.lastTrainSize = null; // the train size last reported (pre_merge.train_size_max)
    this.gateRetryAt = new Map(); // ticket id → ms before which a gate that could not judge is not retried
    this.heldOnMain = new Map(); // ticket id → the broken main commit it waits on; retried once main moves
    this.drainNoted = false; // a merge drain (`factory drain`) was last seen on; so its start and end are each reported once
    this.runGate = runPreMergeTrain; // (ctx, tickets[], {signal}) → verdict; replaceable in tests
    this.runShadow = runShadowGate; // (ctx, ticket, {mainSha, branchSha, verdict, signal}) → record; replaceable in tests
    this.shadowRun = null; // shadow gate in flight (logs only, never blocks or decides anything)
    this.shadowAbort = null;
    this.prescreenRuns = new Map(); // merge plan 4.4/5.4: ticket id -> {promise, abort} of each pre-screen in flight
    this.prescreenPass = loadPrescreenPass(ctx); // merge plan 5.5/5.7: ticket id → the branch commit that passed the pre-screen (saved across restarts)
    this.prescreened = new Map(this.prescreenPass); // ticket id → the branch commit already pre-screened (a saved pass is not screened again)
    this.passMeta = loadPassMeta(ctx); // ticket id → {sha, main, files, depends}: what its pass was earned on (prescreen_recheck)
    this.noVerdict = new Map(); // ticket id → {sha, count, retryAt}: pre-screens that could not judge that branch commit
    this.unscreenedSince = Date.parse(readDispatcherState(ctx).unscreened_since ?? '') || null; // since when nothing in line holds a pass
    this.unscreenedSaid = false;
    this.hopelessSince = new Map(); // ticket id → since when the pre-screen has given up on it
    this.fillSince = null; // since when the idle gate has waited for screening to fill a batch (train_fill)
    this.verifyWaiting = false; // a post-merge check waits for an idle lane: no new pre-screen starts on an idle gate
    this.screenedSize = null; // merge plan 5.5: the size of the next train of pre-screened tickets (pre_merge.train_prescreened_max)
    this.admissionRuns = new Map(); // ticket id → {promise, abort}: admission checks in flight (`pre_merge.admission`)
    this.checkAdmission = runAdmission; // replaceable in tests
    this.admissionSince = null; // ms since an idle gate began to wait for more admitted tickets
    this.verifyRun = null; // post-merge ci-full check in flight (never blocks a merge)
    this.verifyAbort = null;
    this.verifyDelayedSha = null; // main sha whose check was last reported as waiting for an idle gate (once per sha)
    this.nextVerifyAt = 0; // ms; the cooldown between verify runs
    this.verifyHold = false; // the full run of main has claimed the next turn (`beside_gate: false`): no new gate run starts
    this.reloadWaits = false; // a reload waits for the full run to end: no new one starts
    this.cleanupRun = null; // merge plan 5.9: the disk cleanup in flight
    this.nextLowDiskCleanup = 0; // ms; at most one extra cleanup an hour when free space is low
    this.conflictSeen = new Map(); // ticket id → {key: main+branch commit, conflicts}: merge-tree runs once per pair
    this.conflictNote = { held: 0, at: 0 }; // the last report of held conflicting tickets
    this.pairNoted = new Set(); // `id:branch commit` of tickets reported as clashing inside a forming train
    this.diskFree = diskFreeBytes; // (dir) → free bytes; replaceable in tests
    this.execCleanup = undefined; // replaceable in tests
  }

  // ---- bookkeeping ------------------------------------------------------------------------

  #nowMs() {
    return this.ctx.now().getTime();
  }

  /** Log an event once per distinct text per key; a success on the key re-arms it. */
  report(key, text) {
    if (this.reported.get(key) === text) return;
    this.reported.set(key, text);
    appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text });
  }

  async guard(key, fn) {
    try {
      const value = await fn();
      this.reported.delete(key);
      return value;
    } catch (err) {
      this.report(key, `${key} failed: ${err.message}`);
      return undefined;
    }
  }

  /**
   * Run `fn` holding the sole lock on real merges into `ctx.root` (T-2210). With more than one gate
   * lane in flight, each validates concurrently in its own scratch worktree — fine, those are
   * isolated — but the real `git merge` always happens in the one shared checkout, which only
   * supports one merge in progress at a time; without this, two lanes landing at once fail with
   * "the main checkout is mid-merge", not a textual conflict. Callers that check-then-act (the
   * staleness check in `gateGroup`) must do the whole check-and-merge inside one `fn`, not acquire
   * the lock twice, or a sibling could land between the check and the act.
   */
  async withMergeLock(fn) {
    const prior = this.mergeLock;
    let release;
    this.mergeLock = new Promise((resolve) => { release = resolve; });
    await prior;
    try {
      return await fn();
    } finally {
      release();
    }
  }

  heartbeat() {
    this.lastHeartbeat = this.#nowMs();
    updateDispatcherState(this.ctx, { pid: process.pid, heartbeat: nowIso(this.ctx), active: [...this.active.keys()] });
  }

  #lastAction(text) {
    updateDispatcherState(this.ctx, { last_action: `${nowIso(this.ctx)} ${text}` });
  }

  // ---- the tick ---------------------------------------------------------------------------

  /** One full pass: heartbeat, reap, defaults, merge, launch. Never throws. */
  async tick() {
    if (this.ticking) return;
    this.ticking = true;
    try {
      this.lastTick = this.#nowMs();
      this.requestTick = false;
      try {
        reloadConfig(this.ctx);
        this.reported.delete('config');
      } catch (err) {
        this.report('config', `config.json unreadable, keeping the previous one: ${err.message}`);
      }
      if (!this.adopted) this.adopt();
      if (this.daemon) this.heartbeat();
      await this.guard('poll', () => this.poll());
      await this.guard('rate-limit signal', async () => this.applyRateLimitSignal());
      for (const [file, message] of drainBadFiles(this.ctx)) {
        appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `ignoring unreadable state file ${file}: ${message}` });
      }
      await this.guard('advisory defaults', async () => applyAdvisoryDefaults(this.ctx));
      await this.guard('repository check', async () => {
        this.shared = usesSharedCheckout(this.ctx, await repoState(this.ctx));
      });
      await this.guard('security advisory poll', () => this.advisoryPoll());
      if (!this.stopping) await this.guard('admission', () => this.admitAhead());
      if (!this.stopping) await this.guard('merge', () => this.mergePass());
      if (!this.stopping) await this.guard('post-merge verify', () => this.maybeVerifyMain());
      if (!this.stopping) await this.guard('disk cleanup', () => this.maybeCleanDisk());
      if (!this.stopping) await this.guard('deferral watch', async () => this.maybeWatchDeferrals());
      if (!this.stopping) await this.guard('launch', () => this.fill());
      if (this.daemon) this.heartbeat();
    } finally {
      this.ticking = false;
    }
  }

  /**
   * Security-disclosure intake (runbook §1): when `security_intake.enabled`, poll private advisories
   * every `interval_hours`; a failed poll is retried after an hour and is reported on every failure
   * kind (the guard surfaces it as an event), never swallowed as "no reports".
   */
  async advisoryPoll() {
    const cfg = this.ctx.config.security_intake;
    if (!cfg?.enabled) return;
    const now = this.#nowMs();
    if (this.nextAdvisoryPoll && now < this.nextAdvisoryPoll) return;
    this.nextAdvisoryPoll = now + 3_600_000;
    const result = await pollAdvisories(this.ctx, { repo: cfg.repo });
    this.nextAdvisoryPoll = now + (cfg.interval_hours ?? 24) * 3_600_000;
    if (result.created.length) this.requestTick = true;
  }

  /** Take over runs a previous dispatcher left running. */
  adopt() {
    this.adopted = true;
    updateDispatcherState(this.ctx, { merge_gates: [] }); // any gate(s) a previous dispatcher left in flight are gone
    for (const run of listRecentRuns(this.ctx, 200)) {
      if (run.status === 'running' && !this.active.has(run.id)) this.active.set(run.id, run);
    }
  }

  /**
   * Back off when the StopFailure hook reports a usage limit (the limit is account-wide, so a hit
   * in any session counts). A signal older than the backoff window is ignored.
   */
  applyRateLimitSignal() {
    const { ctx } = this;
    const signal = readRateLimitSignal(ctx);
    if (!signal) return;
    const until = Date.parse(signal.ts) + ctx.config.dispatcher.rate_limit_backoff_minutes * 60_000;
    if (until <= this.#nowMs()) return;
    const current = readDispatcherState(ctx).backoff_until;
    if (current && Date.parse(current) >= until) return;
    const iso = new Date(until).toISOString();
    updateDispatcherState(ctx, { backoff_until: iso });
    appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `usage limit reported by ${signal.role ?? 'a session'} (${signal.type}); backing off until ${iso}` });
  }

  // ---- watching workers -------------------------------------------------------------------

  /** Tail logs, enforce time limits, reap finished runs. */
  async poll() {
    let reaped = 0;
    for (const run of [...this.active.values()]) {
      try {
        const tail = this.readLog(run.id);
        const exit = this.exitOf(run);
        if (exit) {
          await this.reap(run, exit);
          reaped += 1;
        } else {
          this.persistLive(run, tail);
          this.enforceLimits(run);
        }
      } catch (err) {
        this.report(`run ${run.id}`, `run ${run.id}: ${err.message}`);
      }
    }
    if (reaped) this.requestTick = true;
  }

  /** Read new log bytes into the run's scanner. */
  readLog(runId) {
    let tail = this.tails.get(runId);
    if (!tail) {
      tail = { scanner: new LogScanner(), offset: 0, dirty: false, persistedAt: 0 };
      this.tails.set(runId, tail);
    }
    const file = runFiles(this.ctx, runId).log;
    let size;
    try {
      size = fs.statSync(file).size;
    } catch {
      return tail;
    }
    while (tail.offset < size) {
      const buf = readRange(file, tail.offset, Math.min(size, tail.offset + READ_CHUNK));
      if (!buf.length) break;
      tail.offset += buf.length;
      if (tail.scanner.push(buf)) tail.dirty = true;
    }
    return tail;
  }

  /** Persist context usage and activity to the run record, at most every `persist_seconds`. */
  persistLive(run, tail) {
    if (!tail.dirty || this.#nowMs() - tail.persistedAt < setting(this.ctx.config, 'persist_seconds') * 1000) return;
    const s = tail.scanner.state;
    const updated = updateEntity(this.ctx, 'runs', run.id, (r) => {
      r.context_tokens = s.context_tokens;
      r.peak_context_tokens = Math.max(r.peak_context_tokens ?? 0, s.peak_context_tokens);
      r.last_activity = s.last_activity ?? r.last_activity;
      r.session_id = s.session_id ?? r.session_id;
    });
    this.active.set(run.id, updated);
    tail.dirty = false;
    tail.persistedAt = this.#nowMs();
  }

  /** null while the worker runs; otherwise how it ended. */
  exitOf(run) {
    const child = this.children.get(run.id);
    if (child) return child.exit;
    if (run.pid) return pidAlive(run.pid) ? null : { code: null, signal: null };
    return this.#nowMs() - Date.parse(run.started) > NO_PID_GRACE_MS ? { code: null, signal: null, error: 'no pid was recorded' } : null;
  }

  enforceLimits(run) {
    const kill = this.killing.get(run.id);
    if (!kill) {
      if (this.#nowMs() - Date.parse(run.started) > this.ctx.config.dispatcher.run_timeout_minutes * 60_000) this.terminate(run, 'timeout');
    } else if (!kill.killed && this.#nowMs() - kill.at > setting(this.ctx.config, 'kill_grace_seconds') * 1000) {
      kill.killed = true;
      if (run.pid) signalPid(run.pid, 'SIGKILL');
      appendEvent(this.ctx, { actor: 'dispatcher', kind: 'run', ticket: run.ticket, run: run.id, text: `${run.id} ignored SIGTERM; sent SIGKILL` });
    }
  }

  /** SIGTERM a worker; SIGKILL follows after `kill_grace_seconds` if it is still there. */
  terminate(run, reason) {
    if (this.killing.has(run.id)) return;
    this.killing.set(run.id, { reason, at: this.#nowMs(), killed: false });
    if (run.pid) signalPid(run.pid, 'SIGTERM');
    appendEvent(this.ctx, { actor: 'dispatcher', kind: 'run', ticket: run.ticket, run: run.id, text: `${run.id} (${run.ticket}, ${run.role}) ${reason}: sent SIGTERM` });
  }

  /**
   * The worker is gone; whatever it started in its process group (go test, make, a hung build) must
   * not outlive it (T-1286). SIGKILL the group, wait briefly for it to empty, then remove harness
   * containers whose owner pid died with it.
   */
  async sweepDescendants(run) {
    // For a run this dispatcher did not spawn (adopted), a live leader pid means the pid was recycled to an
    // unrelated process after the worker died: leave that group alone. While the group has members the
    // kernel cannot reuse its pgid, so a dead leader with a live group is genuinely ours.
    const ours = this.children.has(run.id) || !pidAlive(run.pid);
    if (run.pid && ours && groupAlive(run.pid)) {
      signalGroup(run.pid, 'SIGKILL');
      for (let i = 0; i < 40 && groupAlive(run.pid); i++) await new Promise((r) => setTimeout(r, 50));
    }
    await this.sweepHarness();
  }

  /** Remove harness containers whose owning test process is dead; never throws. */
  async sweepHarness() {
    this.lastHarnessSweep = this.#nowMs();
    try {
      const { removed } = await reapHarnessContainers();
      if (removed.length) appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `removed ${removed.length} orphaned harness container(s): ${removed.join(' ')}` });
    } catch { /* docker is optional */ }
  }

  /** Finalise a finished run and apply its consequences to the ticket. */
  async reap(run, exit) {
    const { ctx } = this;
    await this.sweepDescendants(run);
    const tail = this.readLog(run.id);
    tail.scanner.flush();
    const s = tail.scanner.state;
    const result = s.result;
    const stderr = readTail(runFiles(ctx, run.id).err, 8192);
    const kill = this.killing.get(run.id);
    const keyword = resultKeyword(result?.result_line);
    const signal = readRateLimitSignal(ctx);
    const sessionId = result?.session_id ?? s.session_id ?? run.session_id;
    const rateLimited = !kill && (detectRateLimit({ result, stderr }) || Boolean(signal?.session && signal.session === sessionId));

    // A usage limit wins over a connectivity error; a killed run is neither.
    const unreachable = !kill && !rateLimited && detectConnectivityError({ result, stderr });

    let status = 'failed';
    if (kill) status = 'killed';
    else if (result && !result.is_error && keyword !== 'failed') status = keyword === 'handoff' ? 'handoff' : 'done';

    updateEntity(ctx, 'runs', run.id, (r) => {
      Object.assign(r, {
        status, ended: nowIso(ctx), exit_code: exit.code,
        context_tokens: s.context_tokens, peak_context_tokens: Math.max(r.peak_context_tokens ?? 0, s.peak_context_tokens),
        last_activity: s.last_activity ?? r.last_activity, session_id: result?.session_id ?? s.session_id ?? r.session_id,
        cost_usd: result?.total_cost_usd ?? r.cost_usd, num_turns: result?.num_turns ?? r.num_turns,
        result_line: result?.result_line ?? null, kill_reason: kill?.reason ?? null,
        error: exit.error ?? (status === 'failed' ? (stderr.trim().split('\n').at(-1) || result?.result?.slice(0, 200) || 'worker ended without a result') : null),
      });
    });
    this.active.delete(run.id);
    this.children.delete(run.id);
    this.tails.delete(run.id);
    this.killing.delete(run.id);
    if (!kill && !unreachable && !rateLimited) this.unreachableStreak = 0;

    const ticket = getEntity(ctx, 'tickets', run.ticket);
    let consequence = '';
    if (rateLimited) {
      const until = new Date(this.#nowMs() + ctx.config.dispatcher.rate_limit_backoff_minutes * 60_000).toISOString();
      updateDispatcherState(ctx, { backoff_until: until });
      consequence = `; usage limit hit, backing off until ${until}`;
    } else if (unreachable) {
      consequence = this.applyConnectivityError(run);
    } else if (ticket && kill?.reason !== 'shutdown' && run.snapshot && !madeProgress(run.snapshot, ticket) && ticket.pre_done?.state === 'incomplete' && ticket.pre_done.run === run.id) {
      consequence = applyUnfinishedCheck(ctx, ticket);
    } else if (ticket && kill?.reason !== 'shutdown' && run.snapshot && !madeProgress(run.snapshot, ticket)) {
      const agent = loadAgents(ctx).get(ticket.stage_role ?? run.role) ?? null;
      consequence = `; no progress → ${applyNoProgress(ctx, ticket.id, agent, run.id).action}`;
    }
    appendEvent(ctx, {
      actor: 'dispatcher', kind: 'run', ticket: run.ticket, run: run.id,
      text: `${run.id} ${status}: ${run.ticket} as ${run.role} · ${s.result?.num_turns ?? 0} turns · $${(result?.total_cost_usd ?? 0).toFixed(2)} · ctx ${kTokens(s.peak_context_tokens)}${result?.result_line ? ` — ${result.result_line}` : ''}${consequence}`,
    });
  }

  /**
   * The API could not be reached: not the ticket's fault, so no attempt, no escalation and no
   * stage reassignment — back off and let the ticket be retried. The Nth consecutive failure
   * (any tickets) means an outage: a longer pause and a single 'api unreachable' event.
   * @returns {string} the consequence text for the run event
   */
  applyConnectivityError(run) {
    const { ctx } = this;
    const threshold = setting(ctx.config, 'api_unreachable_threshold');
    this.unreachableStreak = (this.unreachableStreak ?? 0) + 1;
    const outage = this.unreachableStreak >= threshold;
    const minutes = setting(ctx.config, outage ? 'api_unreachable_backoff_minutes' : 'connectivity_backoff_minutes');
    const until = new Date(this.#nowMs() + minutes * 60_000).toISOString();
    const current = readDispatcherState(ctx).backoff_until;
    if (!current || Date.parse(current) < Date.parse(until)) updateDispatcherState(ctx, { backoff_until: until });
    if (this.unreachableStreak === threshold) {
      appendEvent(ctx, {
        actor: 'dispatcher', kind: 'dispatcher', run: run.id,
        text: `api unreachable: ${threshold} consecutive runs failed to reach the API; dispatching paused until ${until}, no tickets blocked`,
      });
    }
    return `; API unreachable (${this.unreachableStreak} in a row), no attempt counted, retrying after ${until}`;
  }

  // ---- merging ----------------------------------------------------------------------------

  /**
   * Finished tickets are taken in queue order (`orderDoneQueue`, T-1296): those a blocked or ready
   * ticket waits on, then by priority, then the earliest done time.
   *
   * Merge every finished ticket that has work on its branch: code tickets that still have a
   * worktree, and any other type whose `factory/<id>` branch has commits ahead of main (a spec
   * or docs ticket must never reach done with its commits stranded on a branch — T-0986).
   * With the pre-merge gate enabled (`dispatcher.pre_merge.enabled`) the gate runs CI on the
   * merge result first, which takes minutes to an hour, so it judges a train of up to
   * `pre_merge.train_size` tickets at once (T-1297) in the background: this pass starts it and
   * returns, and each ticket merges (or is reopened) when the gate finishes.
   */
  async mergePass() {
    if (this.shared) return;
    if (this.mergeDrained()) return;
    const settings = preMergeSettings(this.ctx.config);
    const gated = settings.enabled;
    if (gated && this.heldForFullRun(settings)) return;
    const screenedOnly = gated && settings.screened_only && settings.prescreen_ahead;
    const concurrency = gated ? settings.concurrency : 1;
    if (gated && this.gateLanes.length >= concurrency) { await this.guard('pre-screen', () => this.prescreenAhead(settings)); return; }
    const claimed = new Set(this.gateLanes.flatMap((lane) => lane.ids));
    const done = listEntities(this.ctx, 'tickets').filter((t) => t.status === 'done' && !claimed.has(t.id));
    const code = (t) => isCodeType(this.ctx.config, t.type);
    const stranded = done.some((t) => !code(t)) ? await branchesAheadOfMain(this.ctx) : new Map();
    const pending = done.filter((t) => (code(t) ? t.links?.worktree : stranded.has(t.id)));
    const finished = orderDoneQueue(await this.settleInteractionHolds(await this.settleLanded(pending)), listEntities(this.ctx, 'tickets'));
    const head = this.heldOnMain.size ? await mainSha(this.ctx) : null;
    // Found before anything is spent on them, and left out of everything below: they take no slot and count as nothing.
    const conflicting = gated ? await this.sweepConflicts(finished.filter((t) => isCodeType(this.ctx.config, t.type)), settings) : new Set();
    let size = effectiveTrainSize(this.ctx, settings);
    // Merge plan 5.5: with train_prescreened_max set, a train is built only from tickets that passed the pre-screen on their
    // current branch commit, so it is big without being likely to fail. With none of them in line, the usual size applies.
    const screened = new Set();
    // Only a ticket that may go now counts: a pass on one that may not (parked, embargoed, held until main moves, waiting
    // to be retried, still in the pre-screen) would leave every other ticket waiting for a pass and that one skipped, so
    // no train and, with no run in flight, no pre-screen (2026-11-29).
    const held = (t) => conflicting.has(t.id) || (head && this.heldOnMain.get(t.id) === head) || Boolean(mergeHold(t, this.ctx.config))
      || (this.gateRetryAt.get(t.id) ?? 0) > this.#nowMs() || this.prescreenRuns.has(t.id);
    // With `admission`, only a ticket that passed the check joins a train; one the check cannot judge goes alone once it
    // is at the front of those that may go.
    const admission = gated ? admissionSettings(this.ctx.config) : null;
    const admitted = admission ? await this.admissionView(finished.filter((t) => isCodeType(this.ctx.config, t.type) && !held(t)), admission) : null;
    const goers = admitted ? finished.filter((t) => ['admitted', 'solo'].includes(admitted.get(t.id))) : [];
    const loner = admitted?.get(goers[0]?.id) === 'solo' ? goers[0].id : null;
    const kept = (t) => Boolean(admitted) && (loner ? t.id !== loner : admitted.get(t.id) !== 'admitted');
    const awaiting = Boolean(admitted) && !loner && this.waitsForAdmission(goers.filter((t) => admitted.get(t.id) === 'admitted').length, admission);
    const mayNotGo = (t) => held(t) || kept(t);
    const eligible = gated ? finished.filter((t) => isCodeType(this.ctx.config, t.type) && !mayNotGo(t)) : [];
    if (gated && (settings.train_prescreened_max >= 2 || screenedOnly)) {
      for (const t of eligible) if (await this.passedPrescreen(t)) screened.add(t.id);
      if (screened.size && settings.train_prescreened_max >= 2) size = this.screenedTrainSize(settings);
    }
    // With screened_only: the one unscreened ticket that may go to the full gate now, if any.
    const solo = screenedOnly ? await this.unscreenedTicket(eligible, screened, settings) : null;
    if (solo) size = 1;
    const filling = screenedOnly && !solo && await this.waitsToFill(eligible, screened, size, settings);
    if ((settings.train_size_max >= 2 || screened.size) && size !== this.lastTrainSize) {
      appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: screened.size
        ? `merge train size is now ${size} (largest allowed ${settings.train_prescreened_max}; ${screened.size} pre-screened ticket(s) in line)`
        : `merge train size is now ${size} (largest allowed ${settings.train_size_max}; it follows the pass rate of the last gate verdicts)` });
      this.lastTrainSize = size;
    }
    // With affected_only (and no fallback to the full gate) the train is picked by what its tickets affect.
    const picked = gated && settings.affected_only && !screenedOnly ? await this.pickAffectedTrain(finished, mayNotGo, settings) : null;
    if (picked) size = picked.size;
    const train = [];
    let stack = this.ctx.config.dispatcher.main_branch; // main plus the train so far (a commit once a ticket is in); null if it cannot be built
    let reopened = 0;
    for (const ticket of finished) {
      if (conflicting.has(ticket.id)) continue;
      if (head && this.heldOnMain.get(ticket.id) === head) continue;
      if (this.stopping) return;
      if (this.holdEmbargoed(ticket)) continue;
      if (!gated || !code(ticket)) { // spec/docs branches carry no product code to gate
        if (!train.length) await this.guard(`merge ${ticket.id}`, () => this.withMergeLock(async () => {
          const blockers = await this.mergeBlockers([ticket]);
          this.noteCheckout(ticket.id, blockers, ticket.id);
          if (!blockers.length) await this.mergeOne(ticket);
        }));
        continue;
      }
      if ((this.gateRetryAt.get(ticket.id) ?? 0) > this.#nowMs()) continue;
      if (awaiting || kept(ticket)) continue; // not admitted (yet), or the batch is still filling
      // A ticket still in the pre-screen waits for its verdict: a failing one is reported only after the comparison with
      // main, and a gate run that took it meanwhile dropped that verdict (T-1199 on 2026-11-27). Others go ahead of it.
      if (this.prescreenRuns.has(ticket.id)) continue;
      if (screenedOnly) {
        if (filling || (solo ? ticket.id !== solo : !screened.has(ticket.id))) continue; // only tickets with a pass, or the one allowed alone
      } else if (screened.size && !screened.has(ticket.id)) continue; // not pre-screened yet: it waits its turn, the screened ones go first
      if (picked && !picked.ids.has(ticket.id)) continue; // it affects other things: it waits for a train of its own
      if (size > 1 && !settings.conflict_reopen) { // a ticket that does not merge cleanly with main would take a slot and give nothing back
        if (reopened >= MAX_CONFLICT_REOPENS_PER_PASS) { if (await this.conflictsWithMain(ticket)) continue; }
        else if (await this.reopenIfConflicting(ticket)) { reopened++; continue; }
      }
      if (size > 1 && (await this.mustGateAlone(ticket))) { // go.mod, Makefile, *.mk, tools/ci: can break everyone else
        if (train.length) continue; // it goes first, alone, once it is at the front
        train.push(ticket);
        break;
      }
      // Does it fit on top of the tickets already in this train? Two tickets that each merge cleanly with main can still
      // clash with each other (the same generated API files, say): the second would be left out of the run, so the train
      // would be one ticket. Such a ticket stays done and waits; the next clean one takes the slot.
      if (size > 1 && train.length && stack && (await this.conflictDetail(ticket, stack)) !== null) {
        if (settings.conflict_reopen) await this.noteTrainClash(ticket);
        continue;
      }
      train.push(ticket);
      if (train.length >= size) break;
      if (size > 1 && stack) stack = await this.stackOn(stack, ticket);
    }
    if (!train.length) { // nothing to gate: with prescreen_idle the machine screens meanwhile
      if (gated && settings.prescreen_idle && !this.gateLanes.length) await this.guard('pre-screen', () => this.prescreenAhead(settings));
      return;
    }
    const ids = train.map((t) => t.id);
    const lane = { ids, abort: new AbortController(), run: null };
    lane.startedAt = nowIso(this.ctx);
    this.gateLanes.push(lane);
    this.announceGates();
    lane.run = this.guard(`merge ${ids.join(', ')}`, () => this.gateGroup(train, lane.abort.signal))
      .finally(() => {
        this.gateLanes = this.gateLanes.filter((l) => l !== lane);
        this.requestTick = true;
        this.announceGates();
        this.wake?.();
      });
    // Try to fill another lane in this same pass: the selection above already excludes this
    // lane's tickets (`claimed`), so a second call picks a disjoint train, up to `concurrency`.
    if (this.gateLanes.length < concurrency) await this.mergePass();
  }

  /**
   * `affected_only.max_tickets`: the tickets the next partial gate takes (`lib/affectedtrain.mjs`), the front one always
   * among them. Null: the usual train (a fallback to the full gate, one ticket in line, a ticket that must go alone at
   * the front, or the question could not be answered).
   */
  async pickAffectedTrain(finished, mayNotGo, settings) {
    const { ctx } = this;
    if (readAffectedState(ctx).fallback) return null;
    const line = finished.filter((t) => isCodeType(ctx.config, t.type) && !mayNotGo(t)).slice(0, 30);
    const max = trainCap(settings.affected_only.max_tickets ?? 5, verdictHistory(readRecentEvents(ctx, 2000)));
    if (line.length < 2 || max < 2) return null;
    try {
      const candidates = [];
      for (const t of line) {
        if (await this.mustGateAlone(t)) { if (!candidates.length) return null; continue; }
        const diff = await git(ctx.root, ['diff', '--name-status', '--no-renames', `${ctx.config.dispatcher.main_branch}...refs/heads/${branchName(t.id)}`]);
        if (diff.code !== 0) continue;
        candidates.push({ id: t.id, changes: diff.stdout.split('\n').filter(Boolean).map((l) => ({ status: l[0], path: l.slice(l.indexOf('\t') + 1) })) });
      }
      if (candidates.length < 2) return null;
      const train = await (this.formTrain ?? ((q) => inChild('affected-train', [], JSON.stringify(q))))({
        repo: ctx.root, argv: settings.argv, learned: readLearned(ctx), candidates, maxTickets: max, maxMinutes: settings.affected_only.train_minutes,
      });
      const key = train.ids.join(' ');
      if (key !== this.lastAffectedTrain) {
        this.lastAffectedTrain = key;
        appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `affected-only gate: the next train is ${train.ids.join(', ')} (about ${Math.round(train.minutes)} min${train.full ? ', full gate' : ''}; ${candidates.length - train.ids.length} other(s) in line affect other things)` });
      }
      return { ids: new Set(train.ids), size: train.ids.length };
    } catch (err) {
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `affected-only gate: the train could not be picked by what it affects (${String(err.message).slice(0, 300)}); using the usual train` });
      return null;
    }
  }

  /**
   * With `affected_only` and `beside_gate: false`, the full run of `main` and a gate run take turns on the machine: no
   * gate run starts while the full run is going, nor once it has claimed the next turn (`claimsTurn`).
   */
  heldForFullRun(settings) {
    if (!settings.affected_only || postMergeVerifySettings(this.ctx.config).beside_gate) return false;
    return Boolean(this.verifyRun) || this.verifyHold;
  }

  /**
   * `pre_merge.screened_only`: which unscreened ticket, if any, may go to the full gate alone now. A `gate-first` ticket
   * at once. Otherwise only while nothing in line holds a pass: one the pre-screen can no longer judge when no other can
   * be screened either, and after `unscreened_after_minutes` without a pass the front one, so the line cannot stall.
   * @returns {Promise<string|null>}
   */
  async unscreenedTicket(eligible, screened, settings) {
    const { ctx } = this;
    const first = eligible.find((t) => (t.tags ?? []).includes(GATE_FIRST_TAG) && !screened.has(t.id));
    if (first) return first.id;
    const minutes = settings.screened_only.unscreened_after_minutes;
    const say = (text) => appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text });
    const heads = await this.branchHeads();
    const hopeless = (t) => (t.prescreen_failures ?? 0) >= MAX_PRESCREEN_FAILURES || this.cannotScreen(t.id, heads.get(t.id), settings);
    // A ticket the pre-screen gave up on can never join a train: it must not wait for the line to run dry.
    for (const t of eligible) {
      if (screened.has(t.id) || !hopeless(t)) { this.hopelessSince.delete(t.id); continue; }
      const gaveUp = this.hopelessSince.get(t.id) ?? this.#nowMs();
      this.hopelessSince.set(t.id, gaveUp);
      if (screened.size && this.#nowMs() - gaveUp >= minutes * 60_000) {
        this.hopelessSince.delete(t.id);
        say(`the pre-screen has been unable to judge ${t.id} for ${minutes} minutes: it goes to the full gate alone`);
        return t.id;
      }
    }
    const waiting = !screened.size && (eligible.length > 0 || this.prescreenRuns.size > 0);
    const since = waiting ? this.unscreenedSince ?? this.#nowMs() : null;
    if (since !== this.unscreenedSince) {
      this.unscreenedSince = since;
      updateDispatcherState(ctx, { unscreened_since: since === null ? null : new Date(since).toISOString() });
    }
    if (!waiting) { this.unscreenedSaid = false; return null; }
    if (eligible.length && this.#nowMs() - since >= minutes * 60_000) {
      say(`no pre-screen pass for ${minutes} minutes: ${eligible[0].id} goes to the full gate alone`);
      return eligible[0].id;
    }
    if (eligible.length && !this.prescreenRuns.size && eligible.every(hopeless)) {
      say(`the pre-screen can judge none of the ${eligible.length} ticket(s) in line: ${eligible[0].id} goes to the full gate alone`);
      return eligible[0].id;
    }
    if (!this.unscreenedSaid) {
      this.unscreenedSaid = true;
      say(`no finished ticket in line holds a pre-screen pass: screening goes on and no full run starts until one passes (after ${minutes} minutes the front ticket goes alone)`);
    }
    return null;
  }

  /**
   * `pre_merge.train_fill`: should the idle gate wait a little instead of starting a batch smaller than `min`? Only
   * while screening can still add a ticket, and never longer than `wait_minutes`.
   */
  async waitsToFill(eligible, screened, size, settings) {
    const fill = settings.train_fill;
    const want = Math.min(fill?.min ?? 0, size);
    let more = false;
    if (fill && settings.prescreen_idle && !this.gateLanes.length && screened.size && screened.size < want) {
      const heads = await this.branchHeads();
      more = this.prescreenRuns.size > 0 || (!this.verifyRun && !this.verifyWaiting && eligible.some((t) => !screened.has(t.id)
        && (t.prescreen_failures ?? 0) < MAX_PRESCREEN_FAILURES && this.prescreened.get(t.id) !== heads.get(t.id)));
    }
    if (!more) { this.fillSince = null; return false; }
    if (this.fillSince === null) {
      this.fillSince = this.#nowMs();
      appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `${screened.size} pre-screened ticket(s) in line: the idle gate waits up to ${fill.wait_minutes} minutes for screening to fill the batch (${want} or more)` });
    }
    return this.#nowMs() - this.fillSince < fill.wait_minutes * 60_000;
  }

  /** True when the pre-screen has used up its tries on this branch commit without a verdict. */
  cannotScreen(id, sha, settings) {
    const n = this.noVerdict.get(id);
    return Boolean(n && n.sha === sha && n.count > (settings.screened_only?.retries ?? 0));
  }

  /**
   * A pre-screen of this branch commit ended without a verdict. With `screened_only` it is tried again `retry_minutes`
   * later, up to `retries` times.
   */
  noteNoScreen(ticket, sha, settings, why) {
    const before = this.noVerdict.get(ticket.id);
    const count = before?.sha === sha ? before.count + 1 : 1;
    const so = settings.screened_only;
    const again = Boolean(so) && count <= so.retries;
    this.noVerdict.set(ticket.id, { sha, count, retryAt: again ? this.#nowMs() + so.retry_minutes * 60_000 : null });
    appendEvent(this.ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id}: the pre-screen could not judge it (${count} time(s)), which is no pass and no strike${again ? `; tried again in ${so.retry_minutes} minutes` : ''}: ${why.slice(0, 500)}` });
  }

  /**
   * Merge plan 4.4: while every gate lane is busy, run the cheap pre-screen (`pre_merge.prescreen_argv`) on the first
   * tickets of the line, one at a time and in the background. A ticket that fails it is reopened to its owner with no
   * strike: the failure costs no gate run. A pass changes nothing, the ticket still gets the full gate. A ticket is
   * pre-screened once per branch commit, and given up on after MAX_PRESCREEN_FAILURES so it cannot loop.
   */
  async prescreenAhead(settings) {
    if (!settings.prescreen_ahead || this.stopping) return;
    if (settings.affected_only && (this.verifyRun || this.verifyWaiting)) return; // the full run of main takes their place
    // On an idle gate only with prescreen_idle, and never ahead of the post-merge check, which needs the machine quiet.
    if (!this.gateLanes.length && (!settings.prescreen_idle || this.verifyWaiting || this.verifyRun || this.mergeDrained())) return;
    if (this.prescreenRuns.size >= settings.prescreen_parallel) return;
    const { ctx } = this;
    const claimed = new Set(this.gateLanes.flatMap((lane) => lane.ids));
    const all = listEntities(ctx, 'tickets');
    const done = all.filter((t) => t.status === 'done' && !claimed.has(t.id) && isCodeType(ctx.config, t.type) && t.links?.worktree && !(t.merge_after ?? []).length);
    const head = this.heldOnMain.size ? await mainSha(ctx) : null;
    let reach = settings.prescreen_lookahead || Math.max(1, effectiveTrainSize(ctx, settings));
    if (settings.train_prescreened_max >= 2) reach = Math.max(reach, settings.train_prescreened_max * 2); // enough screened tickets to fill a train
    let reopened = 0;
    // Tickets the pre-screen may never take are left out before the window is cut: with enough of them at the front
    // (13 parked tickets on 2026-11-26) they filled it, and nothing behind them was ever pre-screened.
    const ordered = orderDoneQueue(done, all).filter((t) => !mergeHold(t, ctx.config));
    const conflicting = await this.sweepConflicts(ordered, settings);
    const line = ordered.filter((t) => !conflicting.has(t.id) && (t.prescreen_failures ?? 0) < MAX_PRESCREEN_FAILURES);
    // With screened_only the walk goes down the line until `reach` tickets hold a pass or are being screened, so tickets
    // that failed to be judged at the front never close the window on the ones behind them.
    let covered = 0;
    for (const ticket of settings.screened_only ? line : line.slice(0, reach)) {
      if (this.prescreenRuns.size >= settings.prescreen_parallel) return;
      if (settings.screened_only && covered >= reach) return;
      if (this.prescreenRuns.has(ticket.id)) { covered++; continue; }
      if (head && this.heldOnMain.get(ticket.id) === head) continue;
      if (this.prescreenPass.has(ticket.id) && await this.passedPrescreen(ticket)) { covered++; continue; } // a void pass is earned again
      const sha = (await git(ctx.root, ['rev-parse', '--verify', '-q', `refs/heads/${branchName(ticket.id)}`])).stdout.trim();
      if (!sha) continue;
      if (this.prescreened.get(ticket.id) === sha) {
        const n = this.noVerdict.get(ticket.id);
        if (!(n?.sha === sha && n.retryAt !== null && n.retryAt <= this.#nowMs())) continue;
      }
      // Merge plan 5.5: a ticket that conflicts with main would take a place in the window and never pass, and with screened
      // tickets in line the train builder skips it. Send it back now, as the train builder does, at most 5 per pass.
      if (!settings.conflict_reopen && reopened < MAX_CONFLICT_REOPENS_PER_PASS) { if (await this.reopenIfConflicting(ticket)) { reopened++; continue; } }
      this.prescreened.set(ticket.id, sha); // set first: a run that throws is not retried every tick
      const abort = new AbortController();
      covered++;
      const promise = this.guard(`pre-screen ${ticket.id}`, async () => {
        try {
          await this.prescreenOne(ticket, settings, abort.signal);
        } catch (err) {
          if (abort.signal.aborted) this.prescreened.delete(ticket.id); // stopped by us: not a try
          else this.noteNoScreen(ticket, sha, settings, err.message);
          throw err;
        }
      })
        .finally(() => { this.prescreenRuns.delete(ticket.id); this.requestTick = true; this.wake?.(); });
      this.prescreenRuns.set(ticket.id, { promise, abort });
    }
  }

  // ---- the admission check (`pre_merge.admission`, lib/admission.mjs) ----------------------

  /** Where each of these tickets stands: `admitted`, `solo`, `running`, `refused`, `wait` or `due`. */
  async admissionView(tickets, admission) {
    const main = await this.settledMainSha();
    const heads = await this.branchHeads();
    const out = new Map();
    for (const t of tickets) {
      if (bypassesAdmission(t)) out.set(t.id, 'admitted');
      else if (this.admissionRuns.has(t.id)) out.set(t.id, 'running');
      else out.set(t.id, (await admissionStatus(this.ctx, admission, t, heads.get(t.id), main)).state);
    }
    return out;
  }

  /** Whether an idle gate should wait a little for more admitted tickets before it starts a small batch. */
  waitsForAdmission(ready, admission) {
    if (this.gateLanes.length || !ready || ready >= admission.fill || !this.admissionRuns.size) { this.admissionSince = null; return false; }
    if (this.admissionSince === null) {
      this.admissionSince = this.#nowMs();
      appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `admission: ${ready} ticket(s) admitted; the idle gate waits up to ${admission.fill_wait_minutes} minutes for more (${admission.fill} or more)` });
    }
    return this.#nowMs() - this.admissionSince < admission.fill_wait_minutes * 60_000;
  }

  /**
   * Check the finished tickets at the front of the line in the background, `parallel` at a time, until `lookahead` of
   * them are admitted or being checked. A refused ticket is sent back to its owner with no strike, only so fast
   * (`reopen`); beyond that it stays done and out of every train.
   */
  async admitAhead() {
    const { ctx } = this;
    const settings = preMergeSettings(ctx.config);
    const admission = settings.enabled ? admissionSettings(ctx.config) : null;
    if (!admission || this.shared || this.stopping) return;
    const claimed = new Set(this.gateLanes.flatMap((lane) => lane.ids));
    const all = listEntities(ctx, 'tickets');
    const done = all.filter((t) => t.status === 'done' && !claimed.has(t.id) && isCodeType(ctx.config, t.type) && t.links?.worktree && !(t.merge_after ?? []).length);
    const line = orderDoneQueue(done, all).filter((t) => !mergeHold(t, ctx.config) && !bypassesAdmission(t));
    const main = await this.settledMainSha();
    const heads = await this.branchHeads();
    let covered = 0;
    for (const ticket of line) {
      if (covered >= admission.lookahead || this.stopping) return;
      if (this.admissionRuns.has(ticket.id)) { covered++; continue; }
      const head = heads.get(ticket.id);
      if (!head || (settings.conflict_reopen && await this.conflictsWithMain(ticket))) continue; // conflicts have their own way back
      const status = await admissionStatus(ctx, admission, ticket, head, main);
      if (status.state === 'admitted') covered++;
      else if (status.state === 'refused') this.sendBackRefused(ticket, status.entry, admission);
      else if (status.state === 'due') {
        if (this.admissionRuns.size >= admission.parallel) return;
        this.startAdmission(ticket, head, main, admission);
        covered++;
      }
    }
  }

  startAdmission(ticket, head, main, admission) {
    const abort = new AbortController();
    const promise = this.guard(`admission ${ticket.id}`, async () => {
      let result;
      try {
        result = await this.checkAdmission(this.ctx, ticket, admission, { signal: abort.signal });
      } catch (err) {
        result = { state: 'incomplete', report: `the admission check could not run: ${err.message}` };
      }
      if (abort.signal.aborted) return; // stopped by us: not a try
      const entry = recordAdmission(this.ctx, ticket.id, { head: result.head ?? head, main: result.main ?? main, checks: admission.checks }, result);
      if (entry.state === 'pass') appendEvent(this.ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} passed the admission check` });
      else appendEvent(this.ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: entry.state === 'fail'
        ? `${ticket.id} failed the admission check: it joins no merge train until that is fixed`
        : `${ticket.id}: the admission check could not judge it (${entry.count} time(s)); ${entry.count > admission.retries ? 'it goes to the gate alone' : `tried again in ${admission.retry_minutes} minutes`}` });
    }).finally(() => { this.admissionRuns.delete(ticket.id); this.requestTick = true; this.wake?.(); });
    this.admissionRuns.set(ticket.id, { promise, abort });
  }

  /** Reopen a refused ticket, with no strike, if the limit on how many go back at once allows it. */
  sendBackRefused(ticket, entry, admission) {
    const { ctx } = this;
    if (!reopenSlots(listEntities(ctx, 'tickets'), this.#nowMs(), admission.reopen, 'admission_reopened_at')) return;
    const now = getEntity(ctx, 'tickets', ticket.id);
    if (now?.status !== 'done' || this.gateLanes.some((lane) => lane.ids.includes(ticket.id))) return;
    const main = ctx.config.dispatcher.main_branch;
    const report = (entry.report ?? '').split('\n').filter((l) => !l.startsWith('pre-done check ')).join('\n'); // its first line speaks of an advance
    reopenTicket(ctx, ticket.id, 'dispatcher', `Sent back by the admission check before the merge gate, with no strike: the branch merged with ${main} fails. Merge ${main} into the branch and fix it.\n${report}`.slice(0, 6000));
    updateEntity(ctx, 'tickets', ticket.id, (t) => { t.admission_reopened_at = nowIso(ctx); });
  }

  /** Wait for every admission check in flight (tests, shutdown). */
  async admissionIdle() {
    while (this.admissionRuns.size) await Promise.all([...this.admissionRuns.values()].map((r) => r.promise));
  }

  /** `main`'s commit with no landing in progress: never the state between a merge and its renumber commit. */
  settledMainSha() {
    return this.withMergeLock(() => mainSha(this.ctx));
  }

  /**
   * True when the ticket's branch is at the commit that passed the pre-screen (a worker adding commits voids it) and,
   * with `prescreen_recheck`, `main` has changed nothing it depends on since (`lib/passcheck.mjs`). A void pass is
   * dropped, and the ticket is screened again.
   */
  async passedPrescreen(ticket) {
    const sha = this.prescreenPass.get(ticket.id);
    if (!sha) return false;
    const { ctx } = this;
    const now = (await git(ctx.root, ['rev-parse', '--verify', '-q', `refs/heads/${branchName(ticket.id)}`])).stdout.trim();
    if (now !== sha) return this.dropPass(ticket.id);
    if (!preMergeSettings(ctx.config).prescreen_recheck) return true;
    const meta = this.passMeta.get(ticket.id);
    if (meta?.sha !== sha) return this.dropPass(ticket.id, 'there is no record of the main it was earned on');
    const main = await this.settledMainSha();
    if (meta.main === main) return true;
    const diff = await git(ctx.root, ['diff', '--name-only', '--no-renames', meta.main, main]);
    const broke = diff.code === 0 ? passBroken(diff.stdout.split('\n').filter(Boolean), meta) : '(unreadable history)';
    if (broke) return this.dropPass(ticket.id, `main changed ${broke}, which it depends on`);
    meta.main = main; // what changed up to here leaves the pass; only later changes need a look
    savePrescreenPass(ctx, this.prescreenPass, this.passMeta);
    return true;
  }

  /** Forget a pass; with `why`, say so and let the ticket be screened again. Returns false. */
  dropPass(id, why) {
    this.prescreenPass.delete(id);
    this.passMeta.delete(id);
    savePrescreenPass(this.ctx, this.prescreenPass, this.passMeta);
    if (why) {
      this.prescreened.delete(id);
      appendEvent(this.ctx, { actor: 'dispatcher', kind: 'ticket', ticket: id, text: `${id}: its pre-screen pass no longer holds, ${why}; it is screened again` });
    }
    return false;
  }

  /** Remember a pass and what it was earned on: the branch commit, the main commit and the dependencies the run listed. */
  async recordPass(ticket, sha, mainSha, verdict, settings) {
    this.prescreenPass.set(ticket.id, sha);
    this.noVerdict.delete(ticket.id);
    if (settings.prescreen_recheck) {
      const diff = await git(this.ctx.root, ['diff', '--name-only', '--no-renames', `${mainSha}...${sha}`]);
      let depends = null;
      try { depends = parseDepends(readLog(verdict.log), settings.prescreen_recheck); } catch { /* no log: unknown */ }
      if (diff.code === 0) this.passMeta.set(ticket.id, { sha, main: mainSha, files: diff.stdout.split('\n').filter(Boolean), depends });
    }
    savePrescreenPass(this.ctx, this.prescreenPass, this.passMeta);
  }

  /** The size of the next train of pre-screened tickets: starts at `train_prescreened_start`, grows by one per clean train, halves per refused one. */
  screenedTrainSize(settings) {
    const max = settings.train_prescreened_max;
    this.screenedSize = Math.min(max, Math.max(2, this.screenedSize ?? Math.min(settings.train_prescreened_start, max)));
    return this.screenedSize;
  }

  /** Wait for every pre-screen in flight (tests, shutdown). */
  async prescreenIdle() {
    while (this.prescreenRuns.size) await Promise.all([...this.prescreenRuns.values()].map((r) => r.promise));
  }

  async prescreenOne(ticket, settings, signal) {
    const { ctx } = this;
    const sha = this.prescreened.get(ticket.id);
    const mainSha = await this.settledMainSha();
    const verdict = await this.runGate({ ...ctx, gateExtraEnv: lightEnv(ctx) }, [ticket], { signal, argv: settings.prescreen_argv, mainSha, timeoutMinutes: settings.prescreen_timeout_minutes });
    if (verdict.status === 'pass' && sha) await this.recordPass(ticket, sha, mainSha, verdict, settings);
    // Partly checked: no pass, no strike. The next try runs only what did not finish.
    if (verdict.status === 'partial' || verdict.mainBroken) this.noteNoScreen(ticket, sha, settings, verdict.summary);
    if (verdict.status !== 'blocked' || verdict.mainBroken) return;
    const triage = await this.triageByScope([ticket], verdict, settings);
    if (triage && !triage.rest.length && triage.impossible.length) {
      this.reportUnattributed([ticket.id], triage.impossible, verdict, 'is not sent back by the pre-screen');
      this.noteNoScreen(ticket, sha, settings, `its findings are none the ticket can have caused: ${triage.impossible.slice(0, 4).join(' | ')}`);
      return;
    }
    const now = listEntities(ctx, 'tickets').find((t) => t.id === ticket.id);
    if (!now || now.status !== 'done' || this.gateLanes.some((lane) => lane.ids.includes(ticket.id))) return; // it moved on meanwhile
    const failures = (now.prescreen_failures ?? 0) + 1;
    updateEntity(ctx, 'tickets', ticket.id, (t) => { t.prescreen_failures = failures; });
    appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} failed the pre-screen (${settings.prescreen_argv.join(' ')}) while the gate was busy with another run, so it is reopened with no gate run spent and no strike: ${verdict.summary}` });
    reopenTicket(ctx, ticket.id, 'dispatcher', blockedNote(verdict, ctx.config.dispatcher.main_branch));
  }

  /**
   * True while `factory drain` is on: no new gate run and no automatic merge starts, so `main` stays
   * put for a hand merge. A gate already in flight is untouched (it finishes and lands on its own,
   * not through this pass). The start and the end (or expiry) of a drain are each reported once.
   */
  mergeDrained() {
    const drain = readMergeDrain(this.ctx);
    if (drain.on && !this.drainNoted) {
      this.drainNoted = true;
      appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `merge drain in force until ${drain.until}: no new gate run or automatic merge starts${this.gateLanes.length ? '; the gate run in flight finishes and lands' : ''}` });
    } else if (!drain.on && this.drainNoted) {
      this.drainNoted = false;
      appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: drain.expired ? 'merge drain expired on its own; merging resumes' : 'merge drain over; merging resumes' });
    }
    return drain.on;
  }

  /** Wait for every pre-merge gate in flight (tests, shutdown). */
  async gateIdle() {
    while (this.gateLanes.length) await Promise.all(this.gateLanes.map((lane) => lane.run));
  }

  /**
   * Start a post-merge `ci-full` check when `main` has moved since the last one and none is already
   * running — never more than one at a time, never while this dispatcher is stopping, never while a merge gate
   * run is in flight (T-2618: it waits for the lane to be idle and says so once per sha), and not at all for a sha
   * a complete gate run already covered (that run's findings become the known ones). It does
   * not wait for the result: `tick` keeps merging and launching while it runs in the background.
   */
  async maybeVerifyMain() {
    const { ctx } = this;
    const settings = postMergeVerifySettings(ctx.config);
    this.verifyWaiting = false;
    const gateRun = preMergeSettings(ctx.config);
    // With affected_only this run is the safety net behind the merge gate: lib/safetynet.mjs judges it.
    const guarded = settings.enabled && gateRun.affected_only !== null;
    if (!this.verifyRun) this.verifyHold = false;
    if (!settings.enabled || this.stopping) return;
    const sha = await this.settledMainSha();
    if (!sha) return;
    const known = readKnownFindings(ctx);
    const overdue = guarded && watchUnverified(ctx, settings, known?.sha !== sha, this.#nowMs());
    // A red full run of a commit `main` still sits on is run again (`red_reruns`): one flaky run must not keep the
    // affected-only gate off until something else merges, which with the full gate back on can take hours.
    const again = guarded && known?.sha === sha && redRerunDue(ctx, settings, sha);
    if (this.verifyRun || (known?.sha === sha && !again)) return; // running, or nothing has landed since the last check
    const guard = guarded ? { ...guardFor(ctx), replace: again } : null;
    // A complete gate run on this exact tree already checked it: adopt its findings, run nothing (T-2618). Not for a
    // second run: the saved result of this tree is the red one.
    const base = again ? null : await completeBaselineFor(ctx, gateRun, sha);
    if (base) {
      const result = adoptBaseline(ctx, sha, base);
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `post-merge: ${shortSha(sha)} was already checked by the merge gate's ${gateRun.argv.join(' ')} run (${base.name}); its findings are the known findings and no second run is made` });
      if (guard) await fullRunJudged(ctx, settings, sha, base, guard, (r, merged) => this.raiseMainRedTicket(sha, r, merged, guard));
      else await this.reportVerify(settings, sha, result, known?.sha ?? null);
      return;
    }
    if (settings.paused_until && this.#nowMs() < Date.parse(settings.paused_until)) {
      if (this.verifyPauseSaid !== settings.paused_until) {
        this.verifyPauseSaid = settings.paused_until;
        appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `post-merge: the full run of main is paused until ${settings.paused_until}` });
      }
      return;
    }
    if (this.#nowMs() < this.nextVerifyAt || (guarded && this.reloadWaits)) return;
    const beside = guarded && settings.beside_gate;
    // Taking turns with the gate: whether no new gate run may start before this one.
    const claims = guarded && !beside && claimsTurn(ctx, settings, { overdue, again, now: this.#nowMs() });
    // Never next to a gate run unless `beside_gate`: three heavy runs on one machine timed out tests (2026-12-02).
    // Pre-screens always end first, and none starts while this waits or (guarded) runs.
    if ((this.gateLanes.length && !beside) || this.prescreenRuns.size) {
      this.verifyWaiting = true;
      this.verifyHold = claims;
      if (this.verifyDelayedSha !== sha) {
        this.verifyDelayedSha = sha;
        appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `post-merge: the check of ${shortSha(sha)} waits for the merge gate to be idle; it runs as soon as the lane is free (or is skipped if the gate's own run covers this commit)` });
      }
      if (claims && this.verifyClaimSaid !== sha) {
        this.verifyClaimSaid = sha;
        appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `post-merge: the full run of main is due (${again ? 'second run of a red commit' : `${settings.max_wait_minutes} minutes without one`}): no new gate run starts until it has run` });
      }
      return;
    }
    // An idle moment between two gate runs is not the full run's turn: it would hold the next one for its whole length.
    if (guarded && !beside && !claims && this.gateIsComing()) return;
    this.verifyAbort = new AbortController();
    this.verifyRun = this.guard('post-merge verify', () => this.runVerify(settings, sha, known?.sha ?? null, guard))
      .finally(() => {
        this.verifyRun = null; this.verifyAbort = null; this.verifyHold = false;
        this.nextVerifyAt = this.#nowMs() + settings.cooldown_minutes * 60_000;
      });
  }

  /** An idle gate that is about to start a run: it waits for admission checks or for its batch to fill. */
  gateIsComing() {
    return (this.admissionRuns.size > 0 || this.fillSince !== null) && !this.mergeDrained();
  }

  /**
   * Merge plan 5.9: remove old build caches once a day (`dispatcher.disk_cleanup.every_hours`), and again, at most hourly, whenever
   * free space is below `trigger_free_gb`. It runs in the background like the verify, never blocks a tick, and only ever removes caches.
   */
  async maybeCleanDisk() {
    const { ctx } = this;
    const settings = diskCleanupSettings(ctx.config);
    if (!settings.enabled || this.cleanupRun || this.stopping) return;
    const now = this.#nowMs();
    const free = this.diskFree(ctx.stateDir);
    const low = free !== null && free < settings.trigger_free_gb * 1024 ** 3 && now >= this.nextLowDiskCleanup;
    const due = now - lastCleanupMs(ctx) >= settings.every_hours * 3_600_000;
    if (!due && !low) return;
    this.nextLowDiskCleanup = now + 3_600_000;
    this.cleanupRun = this.guard('disk cleanup', async () => {
      const r = await runDiskCleanup(ctx, settings, { now, freeBytes: this.diskFree, exec: this.execCleanup });
      const gb = (b) => (b / 1024 ** 3).toFixed(1);
      const freed = r.freedBytes === null ? 'freed an unknown amount' : `free space changed by ${r.freedBytes >= 0 ? '+' : '-'}${gb(Math.abs(r.freedBytes))} GB`;
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `disk cleanup (${low && !due ? `free space was ${gb(free)} GB` : 'daily'}): ${freed}${r.failures.length ? `; ${r.failures.length} step(s) failed: ${r.failures.join(' | ')}` : ''}` });
    }).finally(() => { this.cleanupRun = null; });
  }

  /**
  /**
   * T-2593: once per UTC day, warn about ADR-0002 activation deferrals that expire within the manifest's
   * `deferralWarnDays` and raise one P0 ticket (plus a notice) for each whose ticket is not moving. The day is
   * recorded before the pass, so a pass that throws is reported by the guard and tried again tomorrow, not every tick.
   */
  maybeWatchDeferrals() {
    const { ctx } = this;
    const settings = deferralWatchSettings(ctx.config);
    if (!settings.enabled) return;
    const day = ctx.now().toISOString().slice(0, 10);
    if (readDispatcherState(ctx).deferral_watch_day === day) return;
    updateDispatcherState(ctx, { deferral_watch_day: day });
    const r = runDeferralWatch(ctx, { manifest: settings.manifest });
    if (r.filed.length) this.requestTick = true;
  }

  /** Wait for a disk cleanup in flight (tests). */
  async cleanupIdle() {
    while (this.cleanupRun) await this.cleanupRun;
  }

  /** Wait for a post-merge verify in flight (tests, shutdown). */
  async verifyIdle() {
    while (this.verifyRun) await this.verifyRun;
  }

  /**
   * Run the post-merge check and, only when it finds something `ci-full` did not already have,
   * post one loud, informational event naming the new findings and what landed since the last
   * check. Never blocks a merge, never reverts one — this is a notice, not a gate.
   */
  async runVerify(settings, sha, previousSha, guard = null) {
    const { ctx } = this;
    const signal = this.verifyAbort?.signal;
    if (!guard) {
      await this.reportVerify(settings, sha, await runPostMergeVerify(ctx, settings, sha, { signal }), previousSha);
      return;
    }
    appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `post-merge: the full run of ${ctx.config.dispatcher.main_branch} ${shortSha(sha)} starts (${shownArgv(settings.argv)})${guard.replace ? '; this commit was red, so it is run once more' : ''}` });
    let result;
    try {
      result = await runPostMergeVerify(ctx, settings, sha, { signal, guard });
    } catch (err) {
      if (!signal?.aborted) fullRunNoVerdict(ctx, settings, sha, err, this.#nowMs()); // a stop says nothing about the net
      throw err;
    }
    await fullRunJudged(ctx, settings, sha, result, guard, (r, merged) => this.raiseMainRedTicket(sha, r, merged, guard));
  }

  /** One loud event (and, when set, the P0 ticket) for findings the previous check did not have; nothing when there are none. */
  async reportVerify(settings, sha, result, previousSha) {
    const { ctx } = this;
    if (!result.newFindings.length) return;
    let mergedSince = [];
    if (previousSha) {
      const log = await git(ctx.root, ['log', '--oneline', `${previousSha}..${sha}`]);
      if (log.code === 0) mergedSince = log.stdout.trim().split('\n').filter(Boolean);
    }
    const shown = result.newFindings.slice(0, 10);
    appendEvent(ctx, {
      actor: 'dispatcher', kind: 'dispatcher',
      text: `⚠ post-merge: ${settings.argv.join(' ')} on ${ctx.config.dispatcher.main_branch} at ${shortSha(sha)} found ${result.newFindings.length} finding(s) it did not have${previousSha ? ` at ${shortSha(previousSha)}` : ''}: ${shown.join('; ')}${result.newFindings.length > shown.length ? '; …' : ''}.`
        + (mergedSince.length ? ` Landed since the last check: ${mergedSince.join(' | ')}.` : '')
        + ` Logging only — no auto-revert, nothing is blocked. Log: ${result.log}`,
    });
    if (settings.raise_ticket) await this.raiseMainRedTicket(sha, result, mergedSince);
  }

  /**
   * `main` went red after merges landed: open one P0 bug so the regression has an owner instead of a line on the board.
   * No ticket is opened for findings an open `main-red` ticket lists and can be worked (`lib/mainred.mjs`); findings
   * only stuck tickets list get a new one, at most two per finding, after which the CEO is told.
   * @returns {Promise<string>} the ticket that stands for the findings
   */
  async raiseMainRedTicket(sha, result, mergedSince, guard = null) {
    const { ctx } = this;
    const found = await mainRedCoverage(ctx, result.newFindings, sha);
    if (!found.uncovered.length) {
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', ticket: found.by[0], text: `main is red again at ${shortSha(sha)}; ${found.by.join(', ')} ${found.by.length > 1 ? 'are' : 'is'} already open for it, so no second ticket was raised` });
      return found.by[0];
    }
    const cannot = found.stuck.map((t) => `${t.id} lists some of these but cannot be worked: ${t.why}.`).join('\n');
    if (found.hopeless) {
      const title = `main is red and nobody can work the tickets for it: ${found.stuck.map((t) => t.id).join(', ')}`;
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', ticket: found.stuck[0].id, text: `main is red again at ${shortSha(sha)}; ${cannot.replace(/\n/g, ' ')} No further ticket is raised` });
      if (!listEntities(ctx, 'actions').some((a) => a.title === title && a.status !== 'done')) {
        createAction(ctx, { title, detail: `${cannot}\nFindings: ${found.uncovered.slice(0, 10).join(' | ')}. Log: ${result.log}`, why: 'Two tickets already list these findings and neither can be worked; until one is unblocked, nobody is fixing main.', by: 'dispatcher' });
      }
      return found.stuck[0].id;
    }
    const news = found.uncovered;
    const also = [
      found.by.length ? `Also red, already listed by ${found.by.join(', ')}: ${result.newFindings.length - news.length} finding(s).` : null,
      cannot || null,
    ].filter(Boolean).join('\n');
    const main = ctx.config.dispatcher.main_branch;
    const shown = news.slice(0, 20);
    const ticket = createTicket(ctx, {
      title: `${main} is red: ${news.length} new finding(s) in the scheduled full check at ${shortSha(sha)}`,
      type: 'bug', owner: 'backend-engineer', priority: 'P0', status: 'ready', tags: ['main-red'],
      summary: guard
        ? `The full run of ${main} at ${shortSha(sha)} shows ${news.length} finding(s) the last green full run did not have, twice. A merge that was gated on its affected jobs only let it in. Until a full run of ${main} is green again every merge runs the full gate.`
        : `The post-merge full check (${postMergeVerifySettings(ctx.config).argv.join(' ')}) on ${main} at ${shortSha(sha)} found ${news.length} finding(s) it did not have at the previous check. ${main} stays red, so the merge gate keeps refusing tickets for faults that are not theirs, until this is fixed.`,
      body: `New findings:\n${shown.map((f) => `- ${f}`).join('\n')}${news.length > shown.length ? '\n- …' : ''}\n\nLanded since the last ${guard ? 'green full run' : 'check'}:\n${mergedSince.length ? mergedSince.map((m) => `- ${m}`).join('\n') : '- (not known)'}${also ? `\n\n${also}` : ''}\n\nLog: ${result.log}`,
      meta: { kind: 'main-red', sha, findings: news },
      acceptance: [`Each finding above is fixed (or shown to be a false positive and the check corrected), and the full check passes on ${main} with none of them.`, 'The cause is named: the ticket whose merge introduced it, and why the pre-merge gate did not catch it.'],
    }, 'dispatcher');
    appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} raised (P0): ${main} is red at ${shortSha(sha)}` });
    return ticket.id;
  }

  /**
   * Security-disclosure runbook §6: the repo is public, so a ticket tagged `embargoed` is never
   * merged until the tag is removed (fix day). Records the reason once (link + event); the board
   * shows it as held.
   */
  holdEmbargoed(ticket) {
    const { ctx } = this;
    const hold = mergeHold(ticket, ctx.config);
    if (!hold) {
      if (ticket.links?.held) setTicketLinks(ctx, ticket.id, { held: null });
      return false;
    }
    const reason = hold === EMBARGO_TAG ? EMBARGO_REASON : PARKED_REASON;
    if (ticket.links?.held !== reason) {
      setTicketLinks(ctx, ticket.id, { held: reason });
      appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} merge held: ${reason}` });
    }
    return true;
  }

  /**
   * Main itself fails the migration-numbering check (a duplicate or gap that landed without the gate):
   * the refused tickets are not at fault, so they stay `done` with no strike and are not gated again
   * until main moves. One notice tells the CEO while main stays broken.
   */
  holdForBrokenMain(members, verdict) {
    const { ctx } = this;
    const main = ctx.config.dispatcher.main_branch;
    for (const ticket of members) {
      this.heldOnMain.set(ticket.id, verdict.mainSha);
      appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} held at the pre-merge gate, not reopened and no strike: ${verdict.summary}. It is gated again once ${main} changes.` });
    }
    const title = `${main} fails the migration-numbering check, so merges are held`;
    if (listEntities(ctx, 'decisions').some((d) => d.status === 'pending' && d.title === title)) return;
    createDecision(ctx, {
      kind: 'notice',
      title,
      question: `${main} at ${shortSha(verdict.mainSha)} has a duplicate or a gap in its migration numbers, usually from a merge that skipped the pre-merge gate. Tickets reaching the gate are held (not sent back, no strike) until ${main} is fixed. Fix: renumber the migrations on ${main} so they are unique and contiguous.`,
      context: verdict.summary,
    }, { by: 'dispatcher' });
  }

  /** The `main` and ticket-branch commits the real gate is about to judge (null when either is unreadable). */
  async shadowBase(ticket) {
    const { ctx } = this;
    const rev = async (ref) => (await git(ctx.root, ['rev-parse', '--verify', '-q', ref])).stdout.trim();
    const mainSha = await rev(`refs/heads/${ctx.config.dispatcher.main_branch}`);
    const branchSha = await rev(`refs/heads/${branchName(ticket.id)}`);
    return mainSha && branchSha ? { mainSha, branchSha } : null;
  }

  /**
   * Replay the merge the real gate just judged through the shadow (tiered) gate. Fire and forget: the
   * result goes to `state/shadow/results.jsonl` only, and nothing here changes a ticket, a merge or the
   * queue. One shadow run at a time; a ticket that arrives while one is running is recorded as skipped.
   */
  startShadow(ticket, base, verdict) {
    const { ctx } = this;
    if (this.shadowRun) { recordShadowSkip(ctx, ticket, 'the shadow gate was still busy with an earlier ticket', verdict); return; }
    this.shadowAbort = new AbortController();
    this.shadowRun = (async () => {
      try {
        const rec = await this.runShadow(ctx, ticket, { ...base, verdict, signal: this.shadowAbort.signal });
        appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', ticket: ticket.id, text: `shadow gate on ${ticket.id}: ${rec.status}${rec.agreement ? ` (${rec.agreement} with the real gate)` : ''} in ${rec.seconds}s. Logging only; does not affect any merge.` });
      } catch (err) {
        try { recordShadowSkip(ctx, ticket, `shadow gate could not run: ${err.message}`, verdict); } catch { /* the log is best effort */ }
      } finally {
        this.shadowRun = null; this.shadowAbort = null;
      }
    })();
  }

  /**
   * Gate a train once and settle each member (T-1297): green merges every member in queue order,
   * one `--no-ff` merge commit each. Refused with more than one member: the train is split in halves
   * and each half re-gated (the first merges before the second is gated on the new main), so only
   * the ticket that adds the findings is reopened. A member that conflicts with `main` is reopened
   * as before; one that conflicts with an earlier member stays `done` for the next train.
   */
  /**
   * The commit that is `base` with the ticket's branch merged in, built with git plumbing only (`merge-tree`, then
   * `commit-tree`): nothing is checked out, no ref moves, the new commit is unreferenced. Null when the merge
   * conflicts or git fails. Used to ask whether a ticket fits on top of the tickets already in a train.
   */
  async stackOn(base, ticket) {
    const { ctx } = this;
    try {
      const r = await git(ctx.root, ['merge-tree', '--write-tree', base, `refs/heads/${branchName(ticket.id)}`]);
      if (r.code !== 0) return null;
      const tree = r.stdout.trim().split('\n')[0];
      const c = await git(ctx.root, ['-c', 'user.name=factory', '-c', 'user.email=factory@localhost', 'commit-tree', tree,
        '-p', base, '-p', `refs/heads/${branchName(ticket.id)}`, '-m', `train stack ${ticket.id}`]);
      return c.code === 0 ? c.stdout.trim() : null;
    } catch {
      return null;
    }
  }

  /** Every ticket branch's commit, by ticket id. */
  async branchHeads() {
    const r = await git(this.ctx.root, ['for-each-ref', '--format=%(refname:short) %(objectname)', 'refs/heads/factory/']);
    return new Map(r.stdout.split('\n').filter(Boolean).map((l) => { const [name, sha] = l.split(' '); return [name.slice('factory/'.length), sha]; }));
  }

  /**
   * With `pre_merge.conflict_reopen` set: the tickets of `tickets` (queue order) that conflict with `main` right now.
   * Each pair of commits is merged in memory once (`git merge-tree`). As many as `reopenSlots` allows are sent back,
   * the front of the line first; the others stay `done` and are held. Returns the ids of all of them, reopened or held.
   * @returns {Promise<Set<string>>}
   */
  async sweepConflicts(tickets, settings) {
    const out = new Set();
    if (!settings.conflict_reopen) return out;
    const { ctx } = this;
    const main = await this.settledMainSha();
    if (!main) return out;
    const heads = await this.branchHeads();
    let slots = null;
    let held = 0;
    for (const ticket of tickets) {
      if (this.stopping) break;
      if (mergeHold(ticket, ctx.config)) continue; // it may not merge anyway: sending it back would only start workers
      const sha = heads.get(ticket.id);
      if (!sha) continue;
      const key = `${main}:${sha}`;
      let seen = this.conflictSeen.get(ticket.id);
      if (seen?.key !== key) {
        seen = { key, conflicts: (await this.conflictDetail(ticket, main)) !== null };
        this.conflictSeen.set(ticket.id, seen);
      }
      if (!seen.conflicts) continue;
      out.add(ticket.id);
      slots ??= reopenSlots(listEntities(ctx, 'tickets'), this.#nowMs(), settings.conflict_reopen);
      if (slots > 0 && !this.mergeDrained() && await this.reopenForConflict(ticket)) slots--;
      else held++;
    }
    if (held !== this.conflictNote.held && (!this.conflictNote.at || this.#nowMs() - this.conflictNote.at >= 3_600_000)) {
      this.conflictNote = { held, at: this.#nowMs() };
      const { per_hour: perHour, max_open: maxOpen } = settings.conflict_reopen;
      if (held) appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `${held} finished ticket(s) conflict with ${ctx.config.dispatcher.main_branch} and are held out of the pre-screen and the merge trains, with no strike; they are sent back at most ${perHour} an hour and ${maxOpen} at a time` });
    }
    return out;
  }

  /** Send a conflicting ticket back and note when, for the limit (`reopenSlots`). */
  async reopenForConflict(ticket) {
    if (!(await this.reopenIfConflicting(ticket))) return false;
    updateEntity(this.ctx, 'tickets', ticket.id, (t) => { t.conflict_reopened_at = nowIso(this.ctx); });
    return true;
  }

  /** Say once per branch commit that a ticket fits main but not the tickets ahead of it in the train being built. */
  async noteTrainClash(ticket) {
    const key = `${ticket.id}:${(await this.branchHeads()).get(ticket.id)}`;
    if (this.pairNoted.has(key)) return;
    this.pairNoted.add(key);
    appendEvent(this.ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} clashes with a ticket ahead of it in the forming train; it stays done, with no strike, and is held for a later train` });
  }

  /** True when merging the ticket's branch into main would conflict right now. Read-only: nothing is merged. */
  async conflictsWithMain(ticket) {
    return (await this.conflictDetail(ticket)) !== null;
  }

  /** The git conflict lines (at most 6) when the branch conflicts with main, else null. Read-only. */
  async conflictDetail(ticket, against = this.ctx.config.dispatcher.main_branch) {
    const { ctx } = this;
    try {
      const r = await git(ctx.root, ['merge-tree', '--write-tree', against, `refs/heads/${branchName(ticket.id)}`]);
      if (r.code !== 1) return null; // 0 = clean; anything else is a git error, not a known conflict
      // A missing branch also exits 1 (with an error on stderr and no conflict lines), so a conflict is only
      // what git says it is: at least one CONFLICT line.
      const lines = r.stdout.split('\n').filter((l) => /^CONFLICT/.test(l)).slice(0, 6);
      return lines.length ? lines.join(' | ') : null;
    } catch {
      return null;
    }
  }

  /**
   * Merge plan 4.3: a ticket that conflicts with main is reopened for its owner now, as the single-ticket path
   * does, instead of being put in a train, where it takes a slot and is only reopened after the whole gate run.
   * Never merges anything: the check is `git merge-tree`, and the reopen needs the conflict to be found again
   * under the merge lock, so main moving in between cannot turn this into an untested merge.
   * @returns {Promise<boolean>} true when the ticket was reopened
   */
  async reopenIfConflicting(ticket) {
    if (!(await this.conflictsWithMain(ticket))) return false;
    return this.withMergeLock(async () => {
      const detail = await this.conflictDetail(ticket);
      if (detail === null) return false;
      const { ctx } = this;
      const main = ctx.config.dispatcher.main_branch;
      reopenTicket(ctx, ticket.id, 'dispatcher', `merging ${branchName(ticket.id)} into ${main} conflicted (${detail}). Merge ${main} into the branch, resolve the conflicts, re-run the tests and advance again.${ticket.links?.worktree ? '' : ` This ${ticket.type} ticket works in the main checkout, so do the merge in a temporary worktree: git worktree add <dir> ${branchName(ticket.id)}.`}`);
      return true;
    });
  }

  /** True when the ticket changes go.mod, the Makefile, an .mk file or tools/ci, or its files cannot be read. */
  async mustGateAlone(ticket) {
    const { ctx } = this;
    try {
      const diff = await git(ctx.root, ['diff', '--name-only', `${ctx.config.dispatcher.main_branch}...refs/heads/${branchName(ticket.id)}`]);
      return diff.code !== 0 || mustGoAlone(diff.stdout.split('\n').filter(Boolean));
    } catch {
      return true;
    }
  }

  /**
   * A single ticket the pre-merge gate refused: count the strike and either reopen it with the findings or,
   * at `max_gate_failures`, hold it for a CEO decision.
   */
  refuseTicket(ticket, verdict, settings, main) {
    const { ctx } = this;
    appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} merge refused by the pre-merge gate: ${verdict.summary}` });
    const failures = (ticket.gate_failures ?? 0) + 1;
    updateEntity(ctx, 'tickets', ticket.id, (t) => { t.gate_failures = failures; });
    const note = blockedNote(verdict, main);
    if (failures >= settings.max_gate_failures) {
      holdForDecision(ctx, ticket.id, 'dispatcher',
        `the pre-merge gate has refused this ${failures} times in a row; holding for a CEO decision instead of reopening it again. ${note}`);
      createDecision(ctx, {
        kind: 'directional',
        title: `${ticket.id} keeps failing the merge gate`,
        question: `${ticket.id} (${ticket.title}) has failed the full pre-merge test suite ${failures} times in a row. How should the factory proceed?`,
        context: note,
        options: [
          { id: 'retry', label: 'One more try', summary: 'Unblock to ready with a fresh attempt and gate-failure budget; the owner takes another pass.' },
          { id: 'escalate', label: 'Escalate the owner', summary: 'Unblock to ready, reassign to principal-engineer at high effort for the retry.' },
          { id: 'cancel', label: 'Cancel the ticket', summary: 'The approach is not working; cancel rather than keep retrying.' },
        ],
        blocks: [ticket.id],
      }, { by: 'dispatcher', force: true });
      return;
    }
    reopenTicket(ctx, ticket.id, 'dispatcher', note);
  }

  /**
   * Step 2a: a ticket that clashes with another member of its train (the same declaration added twice) is nobody's own
   * fault, so `gate_failures` is not touched. It stays `done` but is held out of the merge queue (`merge_after`) until
   * the other ticket is merged, cancelled or blocked; only then `settleInteractionHolds` sends it to its owner, once,
   * with a note to rebase on main. Without the hold it could be gated alone, pass on main without the other ticket,
   * merge first, and make the other one fail (and take a strike) for a clash it did not cause. After 2 such holds the
   * next one is an ordinary strike and the CEO gets an action: an interaction that keeps coming back is no accident.
   */
  requeueInteraction(ticket, clash, verdict, settings, main) {
    const { ctx } = this;
    const others = clash.with.join(', ');
    const before = ticket.interaction_requeues ?? 0;
    if (before >= MAX_INTERACTION_REQUEUES) {
      appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} clashed with ${others} in ${clash.file} for the ${before + 1}th time; counted as a gate strike` });
      try {
        createAction(ctx, {
          title: `${ticket.id} keeps clashing with ${others} in ${clash.file}`,
          detail: `${clash.ident} is declared by both; it was held back ${before} times already. Gate log: ${verdict.log ?? 'n/a'}`,
          why: 'An interaction that comes back every time needs a person to decide which ticket owns the declaration.',
          by: 'dispatcher',
        });
      } catch { /* the strike below is the signal */ }
      this.refuseTicket(ticket, { ...verdict, findings: [`${clash.file}: ${clash.ident} already declared (also by ${others})`], summary: `${verdict.summary} (clashes with ${others} again)` }, settings, main);
      return;
    }
    appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} held back without a gate strike until ${others} is merged: it clashes with it in ${clash.file} (${clash.ident} is declared by both); not its own fault` });
    updateEntity(ctx, 'tickets', ticket.id, (t) => {
      t.interaction_requeues = before + 1;
      t.merge_after = [...new Set([...(t.merge_after ?? []), ...clash.with])];
      t.merge_after_since ??= nowIso(ctx);
      t.interaction_note = `${ticket.id} and ${others} both declare ${clash.ident} in ${clash.file}`;
    });
  }

  /**
   * Tickets held for an interaction (`merge_after`): they wait while any named ticket is open, released once none is. A
   * named ticket is gone from the wait when it is cancelled or blocked, or merged (`links.merged`, or by git: its branch
   * is gone or not ahead of main, as a hand merge leaves it). Merged: the held ticket goes to its owner now, once, to
   * rebase on main; otherwise the hold just ends. After INTERACTION_HOLD_HOURS the hold ends anyway and the CEO gets one
   * action (once per hold: the field is cleared). Runs after `settleLanded`, so a held ticket already on main is not
   * reopened. Returns the tickets that may be gated.
   */
  async settleInteractionHolds(tickets) {
    const { ctx } = this;
    const byId = new Map(listEntities(ctx, 'tickets').map((t) => [t.id, t]));
    const free = [];
    for (const t of tickets) {
      const after = t.merge_after ?? [];
      if (!after.length) { free.push(t); continue; }
      const state = new Map();
      for (const id of after) {
        const e = byId.get(id);
        if (!e || ['cancelled', 'blocked'].includes(e.status)) { state.set(id, 'gone'); continue; }
        const landed = e.links?.merged || !(await unmergedBranches(ctx, [id])).has(id);
        state.set(id, landed ? 'merged' : 'open');
      }
      const open = [...state].filter(([, v]) => v === 'open').map(([id]) => id);
      if (open.length) {
        const since = Date.parse(t.merge_after_since ?? '');
        if (!Number.isFinite(since)) { updateEntity(ctx, 'tickets', t.id, (x) => { x.merge_after_since = nowIso(ctx); }); continue; }
        if (ctx.now().getTime() - since < INTERACTION_HOLD_HOURS * 3_600_000) continue;
        appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: t.id, text: `${t.id} waited ${INTERACTION_HOLD_HOURS} h for ${open.join(', ')} to merge; released to a normal gate run` });
        try {
          createAction(ctx, {
            title: `${t.id} was held ${INTERACTION_HOLD_HOURS} h for ${open.join(', ')}`,
            detail: `${t.interaction_note ?? `${t.id} clashes with ${open.join(', ')}`}. ${open.join(', ')} has not merged, so ${t.id} goes back to the gate now (hold cleared; ${t.interaction_requeues ?? 0} interaction hold(s) so far).`,
            why: 'A held ticket must not wait forever for one that is stuck: look at why the other ticket has not merged.',
            by: 'dispatcher',
          });
        } catch { /* the release below is the signal */ }
        updateEntity(ctx, 'tickets', t.id, (x) => { x.merge_after = null; x.merge_after_since = null; });
        free.push(t);
        continue;
      }
      const merged = [...state].filter(([, v]) => v === 'merged').map(([id]) => id);
      updateEntity(ctx, 'tickets', t.id, (x) => { x.merge_after = null; x.merge_after_since = null; });
      if (merged.length) {
        reopenTicket(ctx, t.id, 'dispatcher',
          `${t.interaction_note ?? `${t.id} clashes with ${merged.join(', ')}`}; ${merged.join(', ')} is now merged to main. The gate counted no strike for this. Rebase this branch onto main now and resolve the duplicate declaration (reuse or rename it).`);
        continue;
      }
      free.push(t);
    }
    return free;
  }

  /**
   * Merge plan 4.1: who to refuse and who to gate again after a refused train, or null (halve it). Each
   * member's changed files are read against the main the verdict was judged on.
   */
  async planCulprits(members, verdict, scoped = new Map()) {
    const { ctx } = this;
    const base = verdict.mainSha ?? ctx.config.dispatcher.main_branch;
    try {
      const withFiles = await this.memberFiles(members, base);
      if (!withFiles) return null;
      const texts = this.verdictLogs(verdict);
      // A clash is an interaction only when BOTH members' diffs add the declaration: look each one up (git diff -U0 per member and file).
      const added = new Set();
      for (const c of clashCandidates(verdict.findings ?? [])) {
        for (const m of withFiles.filter((w) => w.files.includes(c.file))) {
          const diff = await git(ctx.root, ['diff', '-U0', `${base}...refs/heads/${branchName(m.id)}`, '--', c.file]);
          if (diff.code === 0 && diffAddsDeclaration(diff.stdout, c.ident)) added.add(`${m.id}\0${c.file}\0${c.ident}`);
        }
      }
      return planDrop(verdict.findings ?? [], withFiles, packageDetails(texts), { scoped, adds: (id, ident, file) => added.has(`${id}\0${file}\0${ident}`) });
    } catch {
      return null; // anything unexpected: halve, as before
    }
  }

  /** Each member with the files its branch changes against `base`, or null when one cannot be read. */
  async memberFiles(members, base) {
    const out = [];
    for (const t of members) {
      const diff = await git(this.ctx.root, ['diff', '--name-only', `${base}...refs/heads/${branchName(t.id)}`]);
      if (diff.code !== 0) return null;
      out.push({ id: t.id, files: diff.stdout.split('\n').filter(Boolean) });
    }
    return out;
  }

  /** The logs behind a verdict: the findings are one line each and lose what surrounds them. An unreadable one is left out. */
  verdictLogs(verdict) {
    const texts = [];
    for (const file of [verdict.log, verdict.retry?.log, verdict.retry?.log?.replace(/\.log$/, '-go.log')]) {
      try { if (file) texts.push(readLog(file)); } catch { /* absent or unreadable: no detail from it */ }
    }
    return texts;
  }

  /**
   * With `pre_merge.culprit_target_scopes`: which of a refusal's findings no member can have caused, and which member is
   * likely for a failing target (`scopeTriage`). Null when off or when it cannot be told, so the refusal is handled as before.
   */
  async triageByScope(members, verdict, settings) {
    if (!settings.culprit_target_scopes || !verdict.findings?.length) return null;
    try {
      const files = await this.memberFiles(members, verdict.mainSha ?? this.ctx.config.dispatcher.main_branch);
      if (!files) return null;
      const texts = this.verdictLogs(verdict).map((t) => t.replace(/\/[^\s'"]*?\/\.premerge\/[^/\s'"]+/g, '<root>'));
      const outputOf = (target) => new Set(texts.flatMap((t) => [...extractFindings(outputOfFailedTarget(t, target)).keys()]));
      return scopeTriage(verdict.findings, files, settings.culprit_target_scopes, outputOf);
    } catch {
      return null;
    }
  }

  /** Say, and file one action per set of findings, that a run failed for something none of its tickets can have caused. */
  reportUnattributed(ids, findings, verdict, what) {
    const { ctx } = this;
    const shown = findings.slice(0, 6).join(' | ').slice(0, 500);
    appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `no ticket in this run can have caused ${shown}: ${ids.join(', ')} ${what}. Log: ${verdict.log ?? 'n/a'}` });
    const title = `The merge check fails for something no ticket caused: ${findings[0].slice(0, 120)}`;
    if (listEntities(ctx, 'actions').some((a) => a.title === title && a.status !== 'done')) return;
    try {
      createAction(ctx, {
        title,
        detail: `Tickets ${ids.join(', ')} changed nothing the failing check reads. Findings: ${shown}. Log: ${verdict.log ?? 'n/a'}`,
        why: 'main, the machine or an outside service is at fault; until it is fixed, runs that hit this are held and nothing is blamed',
        by: 'dispatcher',
      });
    } catch { /* the event is the signal */ }
  }

  /**
   * Merge plan 5.12: the cheap check of a train before its full gate run, and of every part a refused train is cut into.
   * Returns its verdict only when it refuses; null means "run the full gate", also when the check itself could not
   * judge: it saves time, the full gate is what protects `main`.
   */
  async checkTrain(group, split, settings, mainSha, signal) {
    if (!settings.train_check_argv || (group.length < 2 && !split)) return null;
    const label = group.map((t) => t.id).join(', ');
    const say = (text) => appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text });
    try {
      const verdict = await this.runGate({ ...this.ctx, gateExtraEnv: lightEnv(this.ctx) }, group, { signal, mainSha, argv: settings.train_check_argv });
      if (verdict.status === 'partial') {
        say(`train check on ${label} could not judge (${String(verdict.summary).slice(0, 400)}); running the full gate`);
        return null;
      }
      if (verdict.status !== 'blocked') {
        say(`train check on ${label} found nothing new; running the full gate`);
        return null;
      }
      say(`train check refused ${label} before the full gate run`);
      return { ...verdict, summary: `${verdict.summary} (found by the train check, before the full gate)` };
    } catch (err) {
      if (signal?.aborted) throw err;
      say(`train check on ${label} could not judge (${String(err.message).slice(0, 300)}); running the full gate`);
      return null;
    }
  }

  /**
   * True when `factory drain` stops a further gate run of `ids`: the run in flight finishes and lands, but no other one
   * starts, neither the full run after a train check nor a part of a split or culprit plan. The tickets stay done.
   */
  drainStopsRun(ids) {
    if (!this.mergeDrained()) return false;
    appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `merge drain: no gate run is started for ${ids.join(', ')}; ${ids.length > 1 ? 'they stay' : 'it stays'} done, with no strike` });
    return true;
  }

  /**
   * `beside_gate: false`: a refused train is cut into further gate runs inside one lane, which the full run waits for.
   * Once `main` has gone unverified for twice `max_wait_minutes` no further part is gated: the tickets stay done.
   */
  fullRunCannotWait(ids) {
    if (!this.verifyHold || !waitedTwice(this.ctx, postMergeVerifySettings(this.ctx.config), this.#nowMs())) return false;
    appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `no further gate run is started for ${ids.join(', ')}: the full run of main has waited twice as long as it may; ${ids.length > 1 ? 'they stay' : 'it stays'} done, with no strike` });
    return true;
  }

  /** What the board and `factory status` read about the gate lanes: each lane's whole train and the part under test now. */
  announceGates() {
    updateDispatcherState(this.ctx, { merge_gates: this.gateLanes.map((l) => ({ tickets: l.ids, started_at: l.startedAt, ...(l.now ? { now: l.now } : {}) })) });
  }

  /** A refused train is cut into further gate runs inside its lane: record which tickets this run tests, and since when. */
  noteGateRun(ids) {
    const lane = this.gateLanes.find((l) => ids.some((id) => l.ids.includes(id)));
    if (!lane) return;
    lane.now = { tickets: ids, started_at: nowIso(this.ctx) };
    this.announceGates();
  }

  async gateGroup(group, signal, split = false) {
    const { ctx } = this;
    const main = ctx.config.dispatcher.main_branch;
    const settings = preMergeSettings(ctx.config);
    const ids = group.map((t) => t.id);
    if (this.drainStopsRun(ids)) return;
    if (split && this.fullRunCannotWait(ids)) return;
    this.noteGateRun(ids);
    let verdict;
    // What the real gate is about to judge, so the shadow gate can replay exactly that merge later.
    const shadowBase = group.length === 1 && shadowGateSettings(ctx.config).enabled ? await this.shadowBase(group[0]) : null;
    let early = false; // the verdict is the train check's refusal: no full run was spent
    let mainSha = null;
    try {
      mainSha = await this.settledMainSha();
      verdict = await this.checkTrain(group, split, settings, mainSha, signal);
      early = verdict !== null;
      if (!early && settings.train_check_argv && this.drainStopsRun(ids)) return; // set while the train check ran
      verdict ??= await this.runGate(ctx, group, { signal, mainSha });
    } catch (err) {
      // The gate could not judge (timeout, stop, worktree failure): never merge on that. Retry later.
      // An error that names its ticket (a failed trial merge) holds only that one back, so the others can go.
      // A gate that keeps failing to judge must not spend a full run every 10 minutes, unseen. The streak is counted by
      // error class on one main commit (the train changes every run) and kept across restarts (state/gate-no-verdict.json):
      // the wait doubles each time (10 min up to 2 h), and the third time in a row an action tells the CEO, once. A stop
      // is not a failure, and any verdict ends the streak.
      const held = err.ticketIds ?? ids;
      let wait = 10 * 60_000;
      if (!signal?.aborted && !err.ticketIds) { // a per-ticket failure (a trial merge) is not the gate failing to run
        const { count, escalate } = noteNoVerdict(ctx, err, mainSha);
        wait = Math.min(10 * 2 ** (count - 1), 120) * 60_000;
        if (escalate) try {
          const why = String(err.message).slice(0, 600);
          appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `the gate could not judge ${held.join(', ')}; ${NO_VERDICT_ESCALATE_AT} gate runs in a row on ${String(mainSha).slice(0, 12)} ended with no verdict for this reason; retries now wait ${Math.round(wait / 60_000)} min and longer. ${why}` });
          createAction(ctx, {
            title: `The merge gate cannot judge (${NO_VERDICT_ESCALATE_AT} runs in a row, same reason)`,
            detail: `Each run ended with no verdict, so nothing merged and no ticket was blamed. Latest tickets: ${held.join(', ')}. Last reason: ${why}`,
            why: 'Retries are slowing down (10 min, doubling to 2 h). Look at the named log; a ticket that breaks a build step or a Makefile rule may need to go back to its owner.',
            by: 'dispatcher',
          });
        } catch { /* telling the CEO must not hide the gate's own error */ }
      }
      for (const id of held) this.gateRetryAt.set(id, this.#nowMs() + wait);
      throw err;
    }
    for (const id of ids) this.gateRetryAt.delete(id);
    // Only a pass or a refusal by the full gate shows the run works: a conflict or the train check's refusal comes from other trains.
    if (!early && (verdict.status === 'pass' || verdict.status === 'blocked')) clearNoVerdict(ctx);
    if (shadowBase && !early) this.startShadow(group[0], shadowBase, verdict);
    if (verdict.fastLane) {
      const fl = verdict.fastLane;
      const result = fl.ok ? (fl.code === 0 ? 'passed' : `failed (exit ${fl.code})`) : 'could not complete';
      const agreement = fl.agreed === null ? 'nothing to compare' : fl.agreed ? 'agreed with the full gate' : 'DISAGREED with the full gate';
      appendEvent(ctx, {
        actor: 'dispatcher', kind: 'dispatcher',
        text: `fast lane (${fl.argv.join(' ')}) on ${ids.join(', ')} ${result} in ${fl.seconds}s — ${agreement}. Logging only; does not affect this merge. Log: ${fl.log}`,
      });
    }
    const triage = verdict.status === 'blocked' && !verdict.mainBroken
      ? await this.triageByScope(group.filter((t) => (verdict.members ?? ids).includes(t.id)), verdict, settings) : null;
    const nobodys = Boolean(triage && !triage.rest.length && triage.impossible.length);
    if (!early && !split && !nobodys && group.length > 1 && settings.train_prescreened_max >= 2 && group.every((t) => this.prescreenPass.has(t.id)) && !verdict.mainBroken) {
      const before = this.screenedTrainSize(settings);
      if (verdict.status === 'pass') this.screenedSize = Math.min(settings.train_prescreened_max, before + 1);
      else if (verdict.status === 'blocked') this.screenedSize = Math.max(2, Math.floor(before / 2));
      if (this.screenedSize !== before) appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `train of pre-screened tickets ${verdict.status === 'pass' ? 'passed' : 'was refused'}: the next one holds up to ${this.screenedSize}` });
    }
    const conflicts = verdict.conflicts ?? [];
    const memberIds = verdict.members ?? ids;
    for (const c of conflicts) {
      const ticket = group.find((t) => t.id === c.id);
      if (c.withMain) { // never mergeOne here: no gate has judged this ticket, so nothing may land it
        if (settings.conflict_reopen && await this.conflictsWithMain(ticket)) {
          await this.sweepConflicts([ticket], settings); // sent back only within the limit, held otherwise
          continue;
        }
        if (!(await this.reopenIfConflicting(ticket))) {
          this.gateRetryAt.set(c.id, this.#nowMs() + 10 * 60_000);
          appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: c.id, text: `${c.id}: the trial merge reported a conflict that a second check does not find on ${main} (${c.detail}); not merged, it is tried again later` });
        }
        continue;
      }
      appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: c.id, text: `${c.id} conflicts with an earlier ticket in its merge train (${c.detail}); it stays done and waits for the next train` });
    }
    const members = group.filter((t) => memberIds.includes(t.id));
    if (!members.length) return;
    const train = members.length > 1 ? ` (train of ${members.length}: ${memberIds.join(', ')})` : '';
    if (verdict.status === 'blocked') {
      if (verdict.mainBroken) { this.holdForBrokenMain(members, verdict); return; }
      if (nobodys) { // no strike, no halving: halving would only spend runs on a fault that is in none of them
        const minutes = settings.unattributed_hold_minutes;
        for (const id of memberIds) this.gateRetryAt.set(id, this.#nowMs() + minutes * 60_000);
        this.reportUnattributed(memberIds, triage.impossible, verdict, `held, with no strike, and tried again in ${minutes} minutes`);
        return;
      }
      if (members.length === 1) {
        this.refuseTicket(members[0], verdict, settings, main);
        return;
      }
      const plan = settings.culprit_split ? await this.planCulprits(members, triage ? { ...verdict, findings: triage.rest } : verdict, triage?.likely) : null;
      if (plan) {
        const refuse = [...plan.drop.keys()];
        const suspects = [...plan.suspect.keys()];
        const clashes = [...plan.interaction.keys()];
        const parts = [
          refuse.length ? `${plan.residual.length ? 'the findings that name a file are' : 'every new finding that names a file is'} in a file only ${refuse.join(', ')} changed, so refusing ${refuse.length > 1 ? 'them' : 'it'}` : null,
          clashes.length ? `${clashes.map((id) => `${id} declares ${plan.interaction.get(id).ident} in ${plan.interaction.get(id).file} like ${plan.interaction.get(id).with.join(', ')}`).join('; ')}, so ${clashes.join(', ')} ${clashes.length > 1 ? 'wait' : 'waits'} for ${clashes.length > 1 ? 'the others' : 'the other'} to merge without a gate strike (a third clash is struck)` : null,
          plan.residual.length ? `${plan.residual.length} finding(s) name nobody; the rest is gated again in full and halved then if they are real` : null,
          suspects.length ? `${suspects.join(', ')} changed the failing package and ${suspects.length > 1 ? 'are' : 'is'} gated alone afterwards` : null,
          plan.keep.length ? `gating ${plan.keep.join(', ')} again` : null,
        ].filter(Boolean);
        appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `pre-merge gate refused the train ${memberIds.join(', ')}: ${verdict.summary}; ${parts.join('; ')}` });
        for (const [id, own] of plan.drop) {
          const ticket = members.find((t) => t.id === id);
          this.refuseTicket(ticket, { ...verdict, findings: own, summary: `${verdict.summary} (in a train with ${memberIds.filter((m) => m !== id).join(', ')}; these findings are in files only ${id} changed)` }, settings, main);
        }
        for (const [id, clash] of plan.interaction) this.requeueInteraction(members.find((t) => t.id === id), clash, verdict, settings, main);
        const rest = members.filter((t) => plan.keep.includes(t.id));
        if (rest.length && !this.stopping) await this.gateGroup(rest, signal, true);
        for (const id of suspects) {
          if (this.stopping) break;
          await this.gateGroup(members.filter((t) => t.id === id), signal, true); // its own verdict: a pass merges it, a refusal is its strike
        }
        return;
      }
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `pre-merge gate refused the train ${memberIds.join(', ')}: ${verdict.summary}; splitting it in halves to find the ticket that adds the findings` });
      const [first, second] = splitTrain(members);
      await this.gateGroup(first, signal, true);
      if (!this.stopping) await this.gateGroup(second, signal, true);
      return;
    }
    // With more than one gate lane in flight (pre_merge.concurrency), a sibling lane can land on
    // `main` while this one was still running its own dry run: this verdict was judged against
    // `verdict.mainSha`, not whatever `main` is now. All the merges of the group and the re-applied
    // renumber happen inside ONE `withMergeLock` call, so a sibling cannot land between this lane's
    // staleness check and its merge, and nothing that reads `main` through `settledMainSha` can see
    // the half-landed state: between a merge and the renumber commit `main` holds two migrations with
    // one number (merge plan 5.10). On a mismatch the remaining members are left `done` for a fresh
    // gate run — never merged unvalidated. (With concurrency 1 this can never fire: nothing else can
    // move main meanwhile.)
    await this.landWhenClean(members, memberIds, verdict, settings, train, signal);
  }

  /**
   * What stops the real merge of `members` into the shared checkout right now, as short descriptions (empty: go).
   * Only what git itself would refuse over: a merge/rebase/cherry-pick/revert already in progress, or uncommitted
   * changes (staged or not, tracked files only) to a file the merge would write: the files each member branch
   * changed since it left `main`, plus the migrations directory when the gate planned a renumber. Dirt elsewhere
   * (a docs worker's edit, a hand merge's leftovers) does not stop it. Any git failure counts as a blocker: the
   * merge is not started blind. Nothing is changed or discarded.
   * @param {object[]} members
   * @param {{renumber?: object[]}} [verdict]
   * @returns {Promise<string[]>}
   */
  async mergeBlockers(members, verdict = {}) {
    const { ctx } = this;
    const out = [];
    try {
      for (const op of ['MERGE_HEAD', 'CHERRY_PICK_HEAD', 'REVERT_HEAD', 'rebase-merge', 'rebase-apply']) {
        const r = await git(ctx.root, ['rev-parse', '--git-path', op]);
        if (r.code === 0 && fs.existsSync(path.resolve(ctx.root, r.stdout.trim()))) out.push(`${op.replace(/_HEAD$/, '').toLowerCase().replace('rebase-', 'rebase ')} in progress`);
      }
      const status = await git(ctx.root, ['status', '--porcelain', '--untracked-files=no']);
      if (status.code !== 0) throw new Error(`git status: ${status.stderr.trim()}`);
      const dirty = new Set(status.stdout.split('\n').filter(Boolean).flatMap((l) => l.slice(3).split(' -> ')));
      if (dirty.size) {
        const writes = new Set();
        for (const ticket of members) {
          const diff = await git(ctx.root, ['diff', '--name-only', '--no-renames', `HEAD...${branchName(ticket.id)}`]);
          if (diff.code !== 0) throw new Error(`git diff for ${ticket.id}: ${diff.stderr.trim()}`);
          for (const f of diff.stdout.split('\n').filter(Boolean)) writes.add(f);
        }
        const dir = verdict.renumber?.length ? preMergeSettings(ctx.config).numbering?.dir : null;
        for (const f of dirty) if (writes.has(f) || (dir && f.startsWith(`${dir}/`))) out.push(f);
      }
    } catch (err) {
      out.push(`(cannot tell: ${err.message})`);
    }
    return out;
  }

  /**
   * Streak bookkeeping for a blocked merge, per `key` (a lane's ticket set, or one ungated ticket): one event when
   * its streak starts, one action item once it has lasted `dirtyAlertAfter` checks; a clean check of that key ends
   * its streak, and no other key's.
   */
  noteCheckout(key, blockers, what) {
    const { ctx } = this;
    if (!blockers.length) { this.dirtyStreaks.delete(key); return; }
    const streak = this.dirtyStreaks.get(key) ?? { n: 0, alerted: false };
    streak.n += 1;
    this.dirtyStreaks.set(key, streak);
    const names = `${blockers.slice(0, 8).join(', ')}${blockers.length > 8 ? `, +${blockers.length - 8} more` : ''}`;
    if (streak.n === 1) {
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `${what}: not merged, the main checkout blocks the merge (${names}); nothing is touched, the merge is retried while it stays like this` });
    }
    if (streak.n >= this.dirtyAlertAfter && !streak.alerted) {
      streak.alerted = true;
      createAction(ctx, {
        title: `Merging is blocked: ${ctx.root} blocks the merge of ${what}`,
        detail: `${what} passed its gate but cannot merge: ${names}. Commit, stash or discard those changes (the factory will not).`,
        why: 'a passed gate run is waiting to land; every minute it waits risks main moving under its verdict',
        by: 'dispatcher',
      });
    }
  }

  /**
   * Land a passed group, but never start the merge while the shared checkout blocks it (`mergeBlockers`).
   * The group waits here (its lane stays in flight, the verdict is kept) and checks again every
   * `dirtyRetryMs`; the check and the merge sit in one merge-lock section. If `main` moves meanwhile,
   * `landGroup`'s own staleness check decides about the verdict as usual. Stopping or aborting ends the wait.
   */
  async landWhenClean(members, memberIds, verdict, settings, train, signal) {
    const what = `${memberIds.join(', ')}${train}`;
    const key = memberIds.join('+');
    for (;;) {
      const blocked = await this.withMergeLock(async () => {
        const blockers = await this.mergeBlockers(members, verdict);
        this.noteCheckout(key, blockers, what);
        if (blockers.length) return true;
        await this.landGroup(members, memberIds, verdict, settings, train);
        return false;
      });
      if (!blocked) return;
      if (this.stopping || signal?.aborted) return; // left done: the gate runs again later
      await new Promise((resolve) => { const t = setTimeout(resolve, this.dirtyRetryMs); signal?.addEventListener('abort', () => { clearTimeout(t); resolve(); }, { once: true }); });
      if (this.stopping || signal?.aborted) return;
    }
  }

  /** Merge a passed group into `main` and re-apply its renumber. The caller holds the merge lock. */
  async landGroup(members, memberIds, verdict, settings, train) {
    const { ctx } = this;
    const main = ctx.config.dispatcher.main_branch;
    let expectedHead = verdict.mainSha;
    let landedAll = true;
    for (const ticket of members) {
      const merged = await (async () => {
        if (!expectedHead) { await this.mergeOne(ticket); return true; } // no mainSha on the verdict: cannot check, merge as before
        const head = (await git(ctx.root, ['rev-parse', 'HEAD'])).stdout.trim();
        if (head !== expectedHead) {
          // `main` moved under this verdict. A move that touched only files no gate job reads (the daily digest,
          // agent memory, plan documents) leaves the verdict true; anything else, or the setting being off,
          // discards it as before. The event always says which, so the setting can be judged on real data.
          const move = await unreadMove(ctx, settings, expectedHead, head);
          const moved = `${main} moved under this gate run (validated at ${expectedHead.slice(0, 8)}, now at ${head.slice(0, 8)}`;
          const what = `${move.files.length} file(s)${move.files.length ? `: ${move.files.slice(0, 3).join(', ')}${move.files.length > 3 ? ', …' : ''}` : ''}`;
          if (move.unread && settings.keep_unread_moves) {
            appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `${ticket.id}${train}: ${moved}), but only ${what} that no gate job reads; the verdict still holds, merging` });
          } else {
            appendEvent(ctx, {
              actor: 'dispatcher', kind: 'dispatcher',
              text: `${ticket.id}${train} not merged: ${moved} — a concurrent gate lane likely landed first); left done for a fresh gate run${move.unread ? `. The move touched only ${what} that no gate job reads: set dispatcher.pre_merge.keep_unread_moves to keep such a verdict` : ''}`,
            });
            return false;
          }
        }
        if (verdict.status === 'pass') {
          appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} pre-merge gate passed (${verdict.mode})${train}: ${verdict.summary}` });
        }
        await this.mergeOne(ticket);
        expectedHead = (await git(ctx.root, ['rev-parse', 'HEAD'])).stdout.trim();
        return true;
      })();
      if (!merged) { landedAll = false; break; }
    }
    // Captured before any real merge of this group: `applyRenumberToMain` needs the same base the
    // gate's dry run used, to find exactly the files this group's merges touched. Skipped unless
    // every member actually landed (a staleness break above means the renumbered tree never fully
    // formed on real main).
    if (landedAll && verdict.renumber?.length) {
      const head = (await git(ctx.root, ['rev-parse', 'HEAD'])).stdout.trim();
      if (head === expectedHead) { await this.applyRenumberToMain(verdict.renumber, memberIds, verdict.mainSha); return; }
      appendEvent(ctx, {
        actor: 'dispatcher', kind: 'dispatcher',
        text: `${memberIds.join(', ')}: main moved right after this group merged, before the gate's auto-renumber could be re-applied to ${main}; the next gate run on migrations fixes it again (T-1067)`,
      });
    }
  }

  /**
   * Re-apply, on the real `main`, a migration renumber the pre-merge gate already validated in its
   * own scratch worktree (T-1067): `mergeOne` redoes the merge for real from the raw ticket branches,
   * so without this the exact collision the gate just fixed reappears on `main` itself. Alert-only
   * on a mismatch (never reverts a merge that already landed): a human fixes it from the note.
   */
  async applyRenumberToMain(plan, ids, mainShaBeforeGroup) {
    const { ctx } = this;
    const main = ctx.config.dispatcher.main_branch;
    const cfg = preMergeSettings(ctx.config).numbering;
    const named = plan.map((r) => `${r.from} -> ${r.to}`).join(', ');
    if (!cfg) { // numbering turned off between the gate run and here (config reload mid-tick): nothing to redo
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `WARNING: ${ids.join(', ')} merged, but the gate's auto-renumber (${named}) could not be re-applied to ${main}: migration numbering is no longer configured. Fix ${main} by hand.` });
      return;
    }
    const applied = await applyMigrationRenumber(ctx.root, plan, cfg.dir, mainShaBeforeGroup);
    const commit = applied ? await git(ctx.root, ['commit', '-m', `chore: migrations: auto-renumber ${named} (pre-merge gate, T-1067)`]) : null;
    if (!commit || commit.code !== 0) {
      appendEvent(ctx, {
        actor: 'dispatcher', kind: 'dispatcher',
        text: `WARNING: ${ids.join(', ')} merged into ${main}, but re-applying the gate's auto-renumber (${named}) failed${commit ? ` (commit: ${commit.stderr.trim()})` : ''}; ${main} may now fail the migration-numbering check. Fix by hand: renumber ${cfg.dir}/${plan.map((r) => r.from).join(', ')}.`,
      });
      return;
    }
    appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `${ids.join(', ')}: re-applied the pre-merge gate's auto-renumber (${named}) on ${main} to avoid a migration-number collision (T-1067)` });
  }

  /**
   * A done ticket whose branch is already an ancestor of main was merged by hand (T-1353): it must not
   * take a slot in a gate train or merge again. Records it as merged at the commit that brought it in,
   * removes its worktree and branch as a normal merge does, and returns the tickets still to merge.
   */
  async settleLanded(tickets) {
    const { ctx } = this;
    const main = ctx.config.dispatcher.main_branch;
    const rest = [];
    for (const ticket of tickets) {
      const commit = this.stopping ? null : await landedCommit(ctx, ticket.id);
      if (!commit) { rest.push(ticket); continue; }
      const problems = await cleanupWorktree(ctx, ticket.id);
      setTicketLinks(ctx, ticket.id, { worktree: null, held: null, merged: nowIso(ctx), merge_commit: commit });
      appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} already on ${main} (${commit.slice(0, 8)}); recorded as merged without a gate run${problems.length ? `; cleanup: ${problems.join('; ')}` : ''}` });
    }
    return rest;
  }

  /** Merge one ticket's branch into main and clean up (the gate, if any, has already judged it). */
  async mergeOne(ticket) {
    const { ctx } = this;
    const main = ctx.config.dispatcher.main_branch;
    const merged = await mergeTicket(ctx, ticket);
    if (merged.status === 'merged') {
      const problems = await cleanupWorktree(ctx, ticket.id);
      setTicketLinks(ctx, ticket.id, { worktree: null, held: null, merged: nowIso(ctx), merge_commit: merged.commit });
      appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} merged into ${main} (${merged.commit.slice(0, 8)})${problems.length ? `; cleanup: ${problems.join('; ')}` : ''}` });
    } else if (merged.status === 'conflict') {
      reopenTicket(ctx, ticket.id, 'dispatcher', `merging ${branchName(ticket.id)} into ${ctx.config.dispatcher.main_branch} conflicted (${merged.detail}). Merge ${ctx.config.dispatcher.main_branch} into the branch, resolve the conflicts, re-run the tests and advance again.${ticket.links?.worktree ? '' : ` This ${ticket.type} ticket works in the main checkout, so do the merge in a temporary worktree: git worktree add <dir> ${branchName(ticket.id)}.`}`);
    } else {
      throw new FactoryError(`merging ${ticket.id} failed: ${merged.detail}`);
    }
  }

  // ---- launching --------------------------------------------------------------------------

  /** Fill free slots until the candidates run out or nothing more can be launched. */
  async fill() {
    const { ctx } = this;
    const skip = new Set();
    for (let round = 0; round < 10 && !this.stopping; round++) {
      const state = { ...(await loadStateWithMerges(ctx)), sharedCheckout: this.shared, skip, disk_free_bytes: diskFreeBytes(ctx.root) };
      const now = ctx.now();
      const gate = launchGate(state, now, ctx.config);
      if (gate) return this.#lastAction(`idle: ${gate}`);
      const picks = selectCandidates(state, now, ctx.config);
      if (!picks.length) return this.#lastAction('idle: nothing to launch');
      let refused = false;
      for (const candidate of picks) {
        const key = candidateKey(candidate);
        try {
          if ((await this.launchCandidate(candidate)) !== 'launched') {
            skip.add(key);
            refused = true;
          }
          this.reported.delete(`launch ${key}`);
        } catch (err) {
          skip.add(key);
          refused = true;
          this.report(`launch ${key}`, `could not launch ${key}: ${err.message}`);
        }
      }
      if (!refused) return undefined;
    }
    return undefined;
  }

  /** Create the ticket for an auto-generated meta candidate. */
  materialize(spec) {
    const { ctx } = this;
    const ticket = createTicket(ctx, {
      title: spec.title, type: 'meta', owner: spec.owner, priority: spec.priority, summary: spec.summary,
      body: spec.body, acceptance: spec.acceptance, tags: spec.tags, status: 'ready', meta: spec.meta,
    }, 'dispatcher');
    for (const id of spec.meta.blocked ?? []) {
      updateEntity(ctx, 'tickets', id, (t) => { t.triaged_at = nowIso(ctx); });
    }
    return ticket;
  }

  /**
   * Validate, claim, prepare the worktree, record the run and start the worker.
   * @returns {Promise<'launched'|'refused'|'blocked'|'failed'>}
   */
  async launchCandidate(candidate) {
    const { ctx } = this;
    const { config } = ctx;
    const role = candidate.role;
    const label = candidate.ticket?.id ?? candidate.create.title;
    const agent = loadAgents(ctx).get(role);
    const override = candidate.ticket?.effort_override ?? null;
    const problems = agent ? checkLaunchPolicy(config, agent, override) : [`there is no agent definition for "${role}"`];
    if (problems.length) {
      this.report(`refuse ${role}`, `refused to launch ${role} for ${label}: ${problems.join('; ')}`);
      return 'refused';
    }

    let ticket = candidate.create ? this.materialize(candidate.create) : candidate.ticket;
    if (ticket.status === 'ready') ticket = claimTicket(ctx, ticket.id, 'dispatcher', await unmergedBranches(ctx, ticket.depends_on ?? []));
    // Merge plan 5.8: work started under hold_ready by park_new_work is tagged, so its branch stays out of the merge queue.
    if (candidate.park && !(ticket.tags ?? []).includes(PARKED_TAG)) {
      ticket = updateEntity(ctx, 'tickets', ticket.id, (t) => { t.tags = [...(t.tags ?? []), PARKED_TAG]; });
      appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, text: `${ticket.id} started as parked work (park_new_work): it will not enter the merge queue` });
    }

    const isolated = isCodeType(config, ticket.type) && !this.shared;
    let cwd = ctx.root;
    if (isolated) {
      try {
        const worktree = await this.withMergeLock(() => ensureWorktree(ctx, ticket.id)); // a new branch starts from a fully landed main
        cwd = worktree.path;
        ticket = setTicketLinks(ctx, ticket.id, { branch: worktree.branch, worktree: worktree.path });
      } catch (err) {
        blockTicket(ctx, ticket.id, 'dispatcher', `worktree setup failed: ${err.message}`);
        return 'blocked';
      }
    }

    const continuation = Boolean(ticket.handoff?.pending);
    const prompt = buildPrompt(ctx, { ticket, role, stage: ticket.status, continuation, isolated });
    const runId = newRunId(ctx);
    const run = {
      id: runId, ticket: ticket.id, stage: ticket.status, role, model: agent.model, effort: override ?? agent.effort,
      pid: null, session_id: null, worktree: isolated ? cwd : null, status: 'running', started: nowIso(ctx), ended: null,
      exit_code: null, context_tokens: 0, peak_context_tokens: 0, cost_usd: 0, num_turns: 0, result_line: null,
      last_activity: null, log: `state/runs/${runId}.log`, continuation,
      snapshot: { status: ticket.status, stage_role: ticket.stage_role ?? null, handoff_latest: ticket.handoff?.latest ?? null },
    };
    putEntity(ctx, 'runs', run);

    let started;
    try {
      started = this.spawnWorker(ctx, { runId, ticketId: ticket.id, role, prompt, cwd, effortOverride: override, agentEffort: agent.effort }, (exit) => {
        const entry = this.children.get(runId);
        if (entry) entry.exit = exit;
      });
    } catch (err) {
      updateEntity(ctx, 'runs', runId, (r) => Object.assign(r, { status: 'failed', ended: nowIso(ctx), error: err.message }));
      const minutes = setting(config, 'launch_failure_backoff_minutes');
      updateDispatcherState(ctx, { backoff_until: new Date(this.#nowMs() + minutes * 60_000).toISOString() });
      this.report('spawn', `${err.message}; backing off ${minutes} min`);
      return 'failed';
    }
    this.reported.delete('spawn');
    this.children.set(runId, { child: started.child, exit: null });
    const live = updateEntity(ctx, 'runs', runId, (r) => { r.pid = started.pid; });
    this.active.set(runId, live);

    const today = localDate(ctx.now());
    updateDispatcherState(ctx, (s) => ({
      runs_today: { date: today, count: (s.runs_today?.date === today ? s.runs_today.count : 0) + 1 },
      active: [...this.active.keys()],
      last_action: `${nowIso(ctx)} launched ${runId} (${ticket.id} · ${role})`,
    }));
    appendEvent(ctx, { actor: 'dispatcher', kind: 'run', ticket: ticket.id, run: runId, text: `launched ${runId}: ${ticket.id} "${ticket.title}" as ${role} (${run.model} · ${run.effort})${continuation ? ' [continuation]' : ''}` });
    return 'launched';
  }

  // ---- reloading --------------------------------------------------------------------------

  /** `factory restart`: reload at the next opportunity, aborting a merge gate in flight. */
  requestRestart() {
    this.restartRequested = true;
    this.wake?.();
  }

  /**
   * Reload this process onto the code now on disk when factory code (lib, bin, board) has landed on
   * main since it started — or at once on `factory restart`. A merge gate in flight postpones an
   * automatic reload (the gate's `make` belongs to this process); a restart aborts it. Workers are
   * never signalled: a successor is started detached, announces itself, and adopts the runs once this
   * process is gone. A successor that does not come up leaves this process running and is reported.
   * @returns {Promise<boolean>} true when handed over (the loop must exit without a shutdown)
   */
  async maybeReload() {
    const { ctx } = this;
    if (!this.daemon || this.stopping || this.reloaded) return false;
    const restart = this.restartRequested;
    if (!restart && ctx.config.dispatcher.auto_reload === false) return false;
    this.reloadWaits = Boolean(this.verifyRun) && !restart; // so no further full run of main starts ahead of the reload
    if ((this.gateLanes.length || this.verifyRun) && !restart) return false; // the next tick after it ends looks again
    const target = await mainSha(ctx);
    let reason = 'factory restart requested';
    if (!restart) {
      if (!target || !this.codeSha || target === this.codeSha) return false;
      let change;
      try {
        change = await factoryChange(ctx, this.codeSha, target);
      } catch (err) { // cannot tell what changed: reloading is cheap and safe, missing a change is not
        change = { changed: true, files: [`(${err.message})`] };
      }
      if (!change.changed) { // knowledge/, product code…: nothing this process has loaded
        this.codeSha = target;
        updateDispatcherState(ctx, { code_sha: target });
        return false;
      }
      reason = `factory code changed on ${ctx.config.dispatcher.main_branch} (${change.files.slice(0, 3).join(', ')}${change.files.length > 3 ? `, +${change.files.length - 3} more` : ''})`;
    }
    this.restartRequested = false;
    if (this.gateLanes.length) { // restart only
      for (const lane of this.gateLanes) lane.abort.abort();
      await this.gateIdle();
    }
    if (this.prescreenRuns.size) { // restart only; the pre-screens belong to this process
      for (const r of this.prescreenRuns.values()) r.abort.abort();
      await this.prescreenIdle();
    }
    if (this.admissionRuns.size) { // they belong to this process too; a check stopped here is made again
      for (const r of this.admissionRuns.values()) r.abort.abort();
      await this.admissionIdle();
    }
    if (this.verifyRun) { // restart only; a verify belongs to this process the same way a gate does
      this.verifyAbort?.abort();
      await this.verifyIdle();
    }
    if (this.shadowRun) { // restart only; the shadow gate runs in this process too
      this.shadowAbort?.abort();
      await this.shadowRun;
    }
    const stale = await stopStaleGateChildren(ctx);
    const from = this.codeSha;
    const to = target ?? from;
    const successor = this.reloadSteps.spawnSuccessor(ctx, this.reloadSteps.bin);
    if (!(await awaitSuccessor(ctx, successor, { timeoutMs: this.reloadSteps.readyTimeoutMs }))) {
      try { process.kill(successor, 'SIGTERM'); } catch { /* already gone */ }
      this.codeSha = to; // do not retry the same commit every tick
      updateDispatcherState(ctx, { code_sha: to });
      appendEvent(ctx, {
        actor: 'dispatcher', kind: 'dispatcher',
        text: `reload to ${shortSha(to)} failed: the replacement dispatcher did not start (see state/dispatcher.log); still running the code from ${shortSha(from)} — fix main, then run: factory restart`,
      });
      return false;
    }
    let boardNote = '';
    try {
      const board = await this.reloadSteps.restartBoard(ctx, this.reloadSteps.bin);
      boardNote = board ? `; board restarted (pid ${board.pid})` : '';
    } catch (err) {
      boardNote = `; board restart failed: ${err.message}`;
    }
    appendEvent(ctx, {
      actor: 'dispatcher', kind: 'dispatcher',
      text: `reload: ${reason}; main ${shortSha(from)} → ${shortSha(to)}; replacement dispatcher pid ${successor} adopts ${this.active.size} running worker(s) (none signalled)${stale.length ? `; stopped ${stale.length} stale gate process(es)` : ''}${boardNote}`,
    });
    this.reloaded = true;
    return true;
  }

  // ---- lifecycle --------------------------------------------------------------------------

  /** Ask the loop to stop; a second call skips the grace period. */
  stop() {
    if (this.stopping) this.forceStop = true;
    this.stopping = true;
    for (const lane of this.gateLanes) lane.abort.abort();
    this.verifyAbort?.abort();
    this.shadowAbort?.abort();
    for (const r of this.prescreenRuns.values()) r.abort.abort();
    for (const r of this.admissionRuns.values()) r.abort.abort();
    this.wake?.();
  }

  sleep(ms) {
    return new Promise((resolve) => {
      const done = () => {
        clearTimeout(timer);
        this.wake = null;
        resolve();
      };
      const timer = setTimeout(done, ms);
      this.wake = done;
    });
  }

  /**
   * Run the dispatcher.
   * @param {{once?: boolean}} [opts] once: a single tick, then return (workers keep running and are adopted later)
   */
  async run({ once = false } = {}) {
    const { ctx } = this;
    if (once) {
      const owner = liveLockOwner(ctx); // a single tick can launch, gate and merge: not next to the daemon
      if (owner && owner.pid !== process.pid) throw new FactoryError(`a dispatcher is already running (pid ${owner.pid}); --once would tick next to it`);
      return this.tick();
    }

    if (process.env.FACTORY_REPLACES) {
      const predecessor = Number(process.env.FACTORY_REPLACES);
      delete process.env.FACTORY_REPLACES; // not for our workers or our own successor
      const gone = await awaitPredecessor(predecessor, (patch) => updateDispatcherState(ctx, patch));
      if (!gone) throw new FactoryError(`the dispatcher I replace (pid ${predecessor}) did not exit`);
    }
    // The singleton: an exclusive lock file, not a read of dispatcher.json. A refused start touches nothing else.
    // A reloading predecessor does not release it: it dies holding it, and the stale lock is reclaimed here.
    const lock = acquireDispatcherLock(ctx);
    const existing = readDispatcherState(ctx);
    if (pidAlive(existing.pid) && existing.pid !== process.pid) {
      lock.release();
      throw new FactoryError(`a dispatcher is already running (pid ${existing.pid})`);
    }
    this.daemon = true;
    this.codeSha = await mainSha(ctx);
    await this.sweepHarness(); // leftovers of runs killed while no dispatcher was watching
    await this.guard('stale gate sweep', () => stopStaleGateChildren(ctx)); // a gate's `make` a dead predecessor left behind
    updateDispatcherState(ctx, { pid: process.pid, started: nowIso(ctx), heartbeat: nowIso(ctx), stopped: null, successor_ready: null, code_sha: this.codeSha, merge_gates: [] });
    appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `dispatcher started (pid ${process.pid}, factory code at ${shortSha(this.codeSha)})` });
    const onSignal = () => this.stop();
    const onRestart = () => this.requestRestart();
    process.on('SIGTERM', onSignal);
    process.on('SIGINT', onSignal);
    process.on('SIGUSR2', onRestart);
    try {
      while (!this.stopping) {
        if (this.#nowMs() - this.lastHarnessSweep >= HARNESS_SWEEP_MS) await this.sweepHarness();
        const due = this.requestTick || this.#nowMs() - this.lastTick >= ctx.config.dispatcher.tick_seconds * 1000;
        if (due || this.restartRequested) {
          // The safe point: between ticks, before this tick can start another merge gate.
          if (await this.guard('reload', () => this.maybeReload())) break;
        }
        if (due) {
          await this.tick();
        } else {
          await this.guard('poll', () => this.poll());
          if (this.#nowMs() - this.lastHeartbeat >= 10_000) this.heartbeat();
        }
        if (!this.stopping && !this.restartRequested) await this.sleep(setting(ctx.config, 'poll_seconds') * 1000);
      }
      if (!this.reloaded) await this.shutdown();
    } finally {
      process.off('SIGTERM', onSignal);
      process.off('SIGINT', onSignal);
      process.off('SIGUSR2', onRestart);
      if (!this.reloaded) lock.release();
      if (!this.reloaded) {
        updateDispatcherState(ctx, { pid: null, stopped: nowIso(ctx), active: [...this.active.keys()] });
        appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: 'dispatcher stopped' });
      }
    }
    return undefined;
  }

  /** Let running workers finish, then terminate the rest; their tickets stay where they are. */
  async shutdown() {
    const { config } = this.ctx;
    const grace = setting(config, 'shutdown_grace_seconds') * 1000;
    const killGrace = setting(config, 'kill_grace_seconds') * 1000;
    appendEvent(this.ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `stopping: giving ${this.active.size} running worker(s) up to ${setting(config, 'shutdown_grace_seconds')} s to finish` });

    const graceEnds = this.#nowMs() + grace;
    while (this.active.size && this.#nowMs() < graceEnds && !this.forceStop) {
      await this.guard('poll', () => this.poll());
      if (this.active.size) await this.sleep(Math.min(1000, Math.max(10, graceEnds - this.#nowMs())));
    }
    for (const run of [...this.active.values()]) this.terminate(run, 'shutdown');
    const killEnds = this.#nowMs() + killGrace + 2000;
    while (this.active.size && this.#nowMs() < killEnds) {
      await this.guard('poll', () => this.poll());
      if (this.active.size) await this.sleep(Math.min(500, Math.max(10, killEnds - this.#nowMs())));
    }
    for (const run of [...this.active.values()]) await this.reap(run, { code: null, signal: 'SIGKILL' });
    await this.gateIdle();
    await this.admissionIdle();
    await this.verifyIdle();
  }
}

/**
 * What `factory run --dry-run` reports: the launch gate, advisory defaults that are due, and for
 * each candidate the role, model, effort, policy verdict and the command that would run. Reads
 * state, changes nothing.
 * @param {object} ctx
 */
export async function planDryRun(ctx) {
  const repo = await repoState(ctx);
  const shared = usesSharedCheckout(ctx, repo);
  const state = { ...(await loadStateWithMerges(ctx)), sharedCheckout: shared, disk_free_bytes: diskFreeBytes(ctx.root) };
  const now = ctx.now();
  const gate = launchGate(state, now, ctx.config);
  const agents = loadAgents(ctx);
  const picks = gate ? [] : selectCandidates(state, now, ctx.config);
  const defaults = state.decisions
    .filter((d) => d.kind === 'advisory' && d.status === 'pending' && d.default_at && Date.parse(d.default_at) <= now.getTime())
    .map((d) => d.id);

  return {
    gate, shared, repo, defaults,
    active: state.runs.filter((r) => r.status === 'running').map((r) => ({ run: r.id, ticket: r.ticket, role: r.role })),
    candidates: picks.map((c) => {
      const agent = agents.get(c.role) ?? null;
      const ticket = c.ticket ?? { id: '(new)', title: c.create.title, type: 'meta', priority: c.create.priority, meta: c.create.meta, handoff: {} };
      const override = ticket.effort_override ?? null;
      const problems = agent ? checkLaunchPolicy(ctx.config, agent, override) : [`there is no agent definition for "${c.role}"`];
      const isolated = isCodeType(ctx.config, ticket.type) && !shared;
      const prompt = buildPrompt(ctx, { ticket, role: c.role, stage: c.stage, continuation: c.continuation, isolated });
      return {
        kind: c.kind, ticket: c.ticket?.id ?? null, title: ticket.title, role: c.role, stage: c.stage,
        model: agent?.model ?? null, effort: override ?? agent?.effort ?? null, continuation: c.continuation,
        creates_meta: c.create ? c.create.kind : null, isolated, refused: problems,
        command: ['claude', ...buildWorkerArgs({ config: ctx.config, role: c.role, prompt: `<prompt: ${prompt.length} chars>`, ticketId: ticket.id, effortOverride: override, agentEffort: agent?.effort ?? null, root: ctx.root })],
      };
    }),
  };
}
