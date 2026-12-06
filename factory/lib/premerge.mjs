// The pre-merge gate (T-0941). Before the dispatcher merges a finished ticket it builds the merge
// result in a throw-away worktree and runs the configured CI command (`make -k ci`) there.
//
//  - Green: merge.
//  - Red while `main` is green: refuse; every finding is new.
//  - Red while `main` is red too: get the findings of the same command on `main` and refuse only if
//    the merge result has a finding `main` does not have. They come from the cache when a cached run
//    is on the same tree, or on a tree that differs only in paths no gate file reads (T-1378,
//    `reusableBaseline`); only otherwise is a fresh run on `main` started. Findings are compared as a
//    multiset keyed by a position-independent text, so an old finding that moves a line does not
//    count and a new one in a red job cannot hide behind the old ones.
//
//  - A make job that a signal ended (a stray `pkill`, the OOM killer) counts as not run (2026-12-02): its findings come
//    from a complete run of it alone. If that run is killed too, there is no verdict, and no result with such a job in it
//    is ever saved as a baseline.
//
//  - A saved result of `main` cannot convict unchecked: before a refusal, the cheap deterministic make targets are run
//    on `main`'s own tree, what `main` shows too is excused and the saved result is corrected (`checkBaselineOnMain`).
//    Go test findings are never excused this way.
//
//  - Findings derived from the repository's refs, not the tree (P7 branch names), never count as new
//    (T-1422, `excuseRefFindings`): the scratch worktree shares the main repo's refs, so another
//    session's branch would otherwise refuse every candidate. The candidate's own branch still does.
//
// Nothing here edits the repository's checks; it only reads their output. Every subprocess runs
// from an argument array, never a shell.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { removeScratchLab } from './scratchlab.mjs';
import { git } from './git.mjs';
import { FactoryError } from './errors.mjs';
import { signalGroup } from './procgroup.mjs';
import { parseMakeDatabase } from './makedb.mjs';
import { describePlan, planInChild } from './affected.mjs';
import { readAffectedState, readLearned } from './affectedstate.mjs';
import { DEFAULT_STALL_MINUTES, StallWatch, procAvailable } from './stallwatch.mjs';
import { appendEvent } from './store.mjs';
import { branchName } from './worktree.mjs';

const ANSI = /\x1b\[[0-9;?]*[A-Za-z]/g;
const MAX_LOG_BYTES = 256 * 1024 * 1024;

export const PRE_MERGE_DEFAULTS = Object.freeze({
  enabled: false,
  argv: ['make', '-k', 'ci'],
  timeout_minutes: 120,
  // Step 1d: a gate run whose whole process tree (plus its own containers) shows no progress at all for this many minutes
  // (60: a wrong kill costs about 90 minutes of lane, and the real hangs lasted 70+) is stopped as hung and retried, before `timeout_minutes`. It is "could not judge": never a pass, never a refusal.
  // 0 = off. See lib/stallwatch.mjs for what counts as progress.
  stall_minutes: DEFAULT_STALL_MINUTES,
  // The throw-away PostgreSQL of every check the factory runs keeps its data in memory (a tmpfs of at most 2 GB each,
  // internal/testlab/harnessdocker) instead of on the disk.
  test_pg_in_memory: false,
  // T-1067: a cheap check that runs on the merge result BEFORE the full command. Each branch passes
  // the migration-numbering test on its own; two parallel branches that both add 00NN only collide
  // once merged, and a red `main` can hide that failure from the ratchet. `null` = off.
  // { dir: 'migrations', argv: ['go', 'test', …], timeout_seconds: 120 }
  numbering: null,
  // T-1297: how many done tickets one gate run judges together (the merge train). 1 = one ticket
  // per run, as before the train.
  train_size: 4,
  // T-2210: how many gate runs (each its own scratch worktree, train and real-merge sequence) may
  // be in flight at once. 1 = the original single lane. Safe to raise once the gate command itself
  // is fast: each lane's test run is fully isolated (its own worktree, its own throwaway Postgres
  // container), and the real-merge step detects and refuses a stale verdict rather than landing a
  // combination that was never actually tested (see `gateGroup`'s staleness check).
  concurrency: 1,
  // T-xxxx: how many times in a row the gate may refuse a ticket before the dispatcher stops
  // reopening it to its owner and opens a CEO decision instead. 1 = escalate on the first refusal.
  max_gate_failures: 2,
  // T-1617: agent worker slots held back from `max_parallel` while a gate run is in flight, so the
  // gate's build/test run keeps CPU and disk headroom however high max_parallel is raised. 0 = off.
  reserved_slots: 2,
  // T-1378: reuse a cached run of the gate command on `main` when the tree differs from the one now
  // only in files under these top-level directories that no gate file mentions (computed from the
  // tree, see `readSurface`). They hold no gate code: knowledge base, agent memory, factory runtime
  // and prototypes. `[]` = always run a fresh baseline per main commit.
  baseline_reuse_roots: ['knowledge', '.claude', 'factory', 'garage'],
  // A gate run that finishes after `main` moved is normally discarded and re-run ("main moved under
  // this gate run"), because the verdict was for a main that no longer exists. When the move touched
  // only files no gate job reads (the daily digest, agent memory, plan documents; see `unreadMove`)
  // the verdict still holds, so with this on the ticket merges instead of losing a 75-minute run.
  // Off by default: the move is always reported, and what it would have done is named.
  keep_unread_moves: false,
  // Merge plan 4.1: when a train of 2+ tickets is refused, map each new finding to the one ticket whose
  // changed files or package it names (`culprit.mjs`), refuse that ticket and gate the rest again,
  // instead of halving. Falls back to halving whenever any finding cannot be blamed on exactly one
  // ticket. Only matters while train_size is above 1. Off by default.
  culprit_split: false,
  // Merge plan 4.2: 0 = off, `train_size` is used as is. 2 or more = the largest train the dispatcher may
  // use; the size actually used follows the pass rate of the last 20 gate verdicts (`trainsize.mjs`):
  // this many at 0.85 or better, 2 at 0.6 or better, 1 below. Rollback: 0.
  train_size_max: 0,
  train_prescreened_max: 0,
  // Merge plan 5.12: before a train's full gate run, run this much cheaper command on the same combined tree (for example
  // `bash factory/bin/light-filter.sh group`). A new finding there refuses or splits the train after minutes instead of
  // after a full run. It can only refuse: a pass changes nothing, the full gate still runs. `null` = off.
  train_check_argv: null,
  // ADR-0012 amendment A1 (owner decision 2026-12-02): judge a merge result with only the jobs and Go tests of `argv` that
  // its change can affect (lib/affected.mjs), and leave the rest to the full run of `main` in the background
  // (`post_merge_verify`, which must be on). `{"train_minutes": n, "max_tickets": n}`: a train takes only tickets that
  // add little to it (lib/affectedtrain.mjs), up to `max_tickets` (default 5) and an estimate of `train_minutes`. While that full run is red or cannot finish, every merge runs all of `argv` again. `null` = off.
  affected_only: null,
  // Before a finished ticket may join a train, run a few of the pre-done checks on its branch merged with `main`, in the
  // background (lib/admission.mjs holds the settings and their defaults). `null` = off.
  admission: null,
  // Merge plan 4.4: while a gate run is in flight, run `prescreen_argv` (the cheap checks, about 5 minutes) on the tickets
  // at the front of the line, side by side with it. A ticket that fails is reopened to its owner at once, with no strike,
  // so the failure costs no gate run. A pass changes nothing: the ticket still gets the full gate. Off by default.
  prescreen_ahead: false,
  prescreen_argv: ['make', 'prescreen'],
  // Merge plan 5.4: how many tickets are pre-screened at the same time, and how far down the line it looks (0 = as many as the
  // next train). With `prescreen_argv` set to the light filter (`bash factory/bin/light-filter.sh`) this is the stage that sends a
  // failing ticket back before it uses a gate run.
  prescreen_parallel: 1,
  prescreen_lookahead: 0,
  // Merge plan 5.1: before a ticket is refused for new findings, run the failing jobs once more in the same
  // candidate tree. A finding counts only if it shows up in both runs, so a flaky test (a block-count tolerance,
  // a timing check) no longer refuses a good ticket. A `make` command re-runs just the targets that failed
  // (`FAILED <target>` findings); any other command is run again whole. Off by default.
  retry_failed_jobs: false,
  // Merge plan 5.2: a saved baseline of `main` (the result of the gate command on a tree) is only reused on the UTC day
  // it was made. A check that depends on the date (an expiring deferral) can fail on an unchanged tree after
  // midnight; without this the old result keeps being used and every ticket looks like it adds the finding. Off by default.
  baseline_daily_refresh: false,
  // A finished ticket that conflicts with `main` (`git merge-tree`) is held out of the pre-screen and the merge trains
  // before any time is spent on it, and sent back to its owner at most `per_hour` times an hour with at most `max_open`
  // sent-back tickets in work at once (each one starts workers). `null` = send it back as soon as it is seen, as before.
  conflict_reopen: null,
  // Trains hold only tickets with a pre-screen pass (needs `prescreen_ahead`). The line cannot stall: a `gate-first`
  // ticket does not wait; a ticket the pre-screen could not judge `retries` + 1 times (retried `retry_minutes` apart), or
  // that failed it too often, may go to the full gate alone when nothing is screened; and after
  // `unscreened_after_minutes` without any pass the front ticket does. `null` = off.
  screened_only: null,
  // Run pre-screens while the gate is idle too, not only beside a gate run.
  prescreen_idle: false,
  // Check a pre-screen pass again once `main` changes something the ticket depends on (`lib/passcheck.mjs`):
  // 'affected' (everything the tested packages import), 'changed' (only what the ticket's own packages import), null = never.
  prescreen_recheck: null,
  // Time limits in minutes for the phases of the light filter (`{quick, fitness, go, main}`, see `bin/light-filter.sh`).
  // A phase that runs out leaves a partial result: findings of what finished still refuse, a run without any is no pass
  // and no refusal, and finished work is not run again (a ledger under `state/lightfilter`). `null` = no limits.
  prescreen_phase_minutes: null,
  // Let the pre-screen's Go tests use Go's test cache, so a retry or re-check runs only what changed or did not finish.
  // The full gate always runs every test.
  prescreen_go_cache: false,
  // The overall limit of a pre-screen, above the sum of its phases. 0 = `timeout_minutes`.
  prescreen_timeout_minutes: 0,
  // What each cheap make target reads (`{"lint-web": ["web/"], …}`: `dir/`, `*.ext` or a file name; a Makefile, `*.mk`
  // or `tools/ci/` change counts for every target). With it a failing target is blamed on the one member that changed
  // such a path, and a refusal made only of targets no member changed an input of holds the tickets with no strike and no
  // halving (`culprit.mjs` `scopeTriage`). Only list targets whose inputs are certain. `null` = off.
  culprit_target_scopes: null,
  // How long tickets held for such a failure wait before they are tried again.
  unattributed_hold_minutes: 120,
  // The size of the first train of pre-screened tickets (it grows by one per clean train up to `train_prescreened_max`).
  train_prescreened_start: 4,
  // With `screened_only` and `prescreen_idle`: an idle gate that would start fewer than `min` screened tickets while
  // screening can still add some waits up to `wait_minutes` for them. `null` = start at once.
  train_fill: null,
});

/**
 * The effective gate settings (config.json `dispatcher.pre_merge` over the defaults).
 * @param {object} config
 */
export function preMergeSettings(config) {
  const s = { ...PRE_MERGE_DEFAULTS, ...(config.dispatcher?.pre_merge ?? {}) };
  if (!Array.isArray(s.argv) || !s.argv.length || s.argv.some((a) => typeof a !== 'string')) {
    throw new FactoryError('dispatcher.pre_merge.argv must be a non-empty array of strings');
  }
  if (typeof s.stall_minutes !== 'number' || !Number.isFinite(s.stall_minutes) || s.stall_minutes < 0) {
    throw new FactoryError('dispatcher.pre_merge.stall_minutes must be 0 (off) or a number of minutes above 0');
  }
  if (!Number.isInteger(s.train_size) || s.train_size < 1) {
    throw new FactoryError('dispatcher.pre_merge.train_size must be a whole number of at least 1');
  }
  if (!Number.isInteger(s.concurrency) || s.concurrency < 1) {
    throw new FactoryError('dispatcher.pre_merge.concurrency must be a whole number of at least 1');
  }
  if (!Number.isInteger(s.max_gate_failures) || s.max_gate_failures < 1) {
    throw new FactoryError('dispatcher.pre_merge.max_gate_failures must be a whole number of at least 1');
  }
  if (typeof s.keep_unread_moves !== 'boolean') {
    throw new FactoryError('dispatcher.pre_merge.keep_unread_moves must be true or false');
  }
  if (!Number.isInteger(s.train_prescreened_max) || s.train_prescreened_max === 1 || s.train_prescreened_max < 0) {
    throw new FactoryError('dispatcher.pre_merge.train_prescreened_max must be 0 (off) or a whole number of 2 or more');
  }
  if (s.train_check_argv !== null && (!Array.isArray(s.train_check_argv) || !s.train_check_argv.length || s.train_check_argv.some((a) => typeof a !== 'string'))) {
    throw new FactoryError('dispatcher.pre_merge.train_check_argv must be null (off) or a non-empty array of strings');
  }
  const ao = s.affected_only;
  if (ao !== null && (typeof ao !== 'object' || !(typeof ao.train_minutes === 'number' && ao.train_minutes > 0)
    || (ao.max_tickets !== undefined && !(Number.isInteger(ao.max_tickets) && ao.max_tickets >= 1)))) {
    throw new FactoryError('dispatcher.pre_merge.affected_only must be null (off) or {"train_minutes": n, "max_tickets": n}');
  }
  if (ao !== null && config.dispatcher?.post_merge_verify?.enabled !== true) {
    throw new FactoryError('dispatcher.pre_merge.affected_only needs dispatcher.post_merge_verify.enabled: the full run of main is what finds what a partial gate leaves out');
  }
  if (!Number.isInteger(s.train_size_max) || s.train_size_max < 0) {
    throw new FactoryError('dispatcher.pre_merge.train_size_max must be a whole number, 0 (off) or more');
  }
  if (typeof s.test_pg_in_memory !== 'boolean') {
    throw new FactoryError('dispatcher.pre_merge.test_pg_in_memory must be true or false');
  }
  if (typeof s.culprit_split !== 'boolean') {
    throw new FactoryError('dispatcher.pre_merge.culprit_split must be true or false');
  }
  if (typeof s.prescreen_ahead !== 'boolean') {
    throw new FactoryError('dispatcher.pre_merge.prescreen_ahead must be true or false');
  }
  if (!Array.isArray(s.prescreen_argv) || !s.prescreen_argv.length || s.prescreen_argv.some((a) => typeof a !== 'string')) {
    throw new FactoryError('dispatcher.pre_merge.prescreen_argv must be a non-empty array of strings');
  }
  if (!Number.isInteger(s.prescreen_parallel) || s.prescreen_parallel < 1) {
    throw new FactoryError('dispatcher.pre_merge.prescreen_parallel must be a whole number of at least 1');
  }
  if (!Number.isInteger(s.prescreen_lookahead) || s.prescreen_lookahead < 0) {
    throw new FactoryError('dispatcher.pre_merge.prescreen_lookahead must be a whole number, 0 or more');
  }
  if (typeof s.retry_failed_jobs !== 'boolean') {
    throw new FactoryError('dispatcher.pre_merge.retry_failed_jobs must be true or false');
  }
  if (typeof s.baseline_daily_refresh !== 'boolean') {
    throw new FactoryError('dispatcher.pre_merge.baseline_daily_refresh must be true or false');
  }
  const c = s.conflict_reopen;
  if (c !== null && (typeof c !== 'object' || ![c.per_hour, c.max_open].every((n) => Number.isInteger(n) && n >= 0))) {
    throw new FactoryError('dispatcher.pre_merge.conflict_reopen must be null or {"per_hour": n, "max_open": n} with whole numbers of 0 or more');
  }
  const so = s.screened_only;
  if (so !== null && (typeof so !== 'object' || ![so.unscreened_after_minutes, so.retries, so.retry_minutes].every((n) => Number.isInteger(n) && n >= 0))) {
    throw new FactoryError('dispatcher.pre_merge.screened_only must be null or {"unscreened_after_minutes": n, "retries": n, "retry_minutes": n} with whole numbers of 0 or more');
  }
  if (typeof s.prescreen_idle !== 'boolean') throw new FactoryError('dispatcher.pre_merge.prescreen_idle must be true or false');
  if (![null, 'affected', 'changed'].includes(s.prescreen_recheck)) throw new FactoryError('dispatcher.pre_merge.prescreen_recheck must be null, "affected" or "changed"');
  const pp = s.prescreen_phase_minutes;
  if (pp !== null && (typeof pp !== 'object' || !PHASES.every((k) => typeof pp[k] === 'number' && pp[k] >= 0) || Object.keys(pp).some((k) => !PHASES.includes(k)))) {
    throw new FactoryError(`dispatcher.pre_merge.prescreen_phase_minutes must be null or {${PHASES.join(', ')}} in minutes (0 = no limit)`);
  }
  if (typeof s.prescreen_go_cache !== 'boolean') throw new FactoryError('dispatcher.pre_merge.prescreen_go_cache must be true or false');
  if (typeof s.prescreen_timeout_minutes !== 'number' || !(s.prescreen_timeout_minutes >= 0)) throw new FactoryError('dispatcher.pre_merge.prescreen_timeout_minutes must be 0 or a number of minutes');
  const ts = s.culprit_target_scopes;
  if (ts !== null && (typeof ts !== 'object' || Array.isArray(ts) || Object.values(ts).some((v) => !Array.isArray(v) || !v.length || v.some((p) => typeof p !== 'string' || !p)))) {
    throw new FactoryError('dispatcher.pre_merge.culprit_target_scopes must be null or {"<make target>": ["<path>", …]}');
  }
  if (typeof s.unattributed_hold_minutes !== 'number' || !(s.unattributed_hold_minutes >= 0)) throw new FactoryError('dispatcher.pre_merge.unattributed_hold_minutes must be 0 or a number of minutes');
  if (!Number.isInteger(s.train_prescreened_start) || s.train_prescreened_start < 2) throw new FactoryError('dispatcher.pre_merge.train_prescreened_start must be a whole number of 2 or more');
  const fill = s.train_fill;
  if (fill !== null && (typeof fill !== 'object' || !(Number.isInteger(fill.min) && fill.min >= 1) || !(Number.isInteger(fill.wait_minutes) && fill.wait_minutes >= 0))) {
    throw new FactoryError('dispatcher.pre_merge.train_fill must be null or {"min": n, "wait_minutes": n}');
  }
  if (!Number.isInteger(s.reserved_slots) || s.reserved_slots < 0) {
    throw new FactoryError('dispatcher.pre_merge.reserved_slots must be a whole number, 0 or more');
  }
  if (!Array.isArray(s.baseline_reuse_roots) || s.baseline_reuse_roots.some((r) => typeof r !== 'string' || !/^[\w.-]+$/.test(r))) {
    throw new FactoryError('dispatcher.pre_merge.baseline_reuse_roots must be an array of top-level directory names');
  }
  const n = s.numbering;
  if (n !== null && n !== undefined) {
    if (typeof n.dir !== 'string' || !n.dir || !Array.isArray(n.argv) || !n.argv.length || n.argv.some((a) => typeof a !== 'string')) {
      throw new FactoryError('dispatcher.pre_merge.numbering needs a "dir" string and a non-empty "argv" array of strings');
    }
    s.numbering = { timeout_seconds: 120, ...n };
  }
  return s;
}

// ---- findings ----------------------------------------------------------------------------

// Bump when findingKey/extractFindings key a line differently: it invalidates cached baselines (see argvTag).
const KEY_VERSION = 2;

// What differs between two runs of an unchanged tree and is not part of a finding: durations,
// timestamps (ISO, clock times, `5:45AM` log stamps), addresses and content hashes (a fuzz crasher's
// file name, a commit id). T-1470.
const stripTimes = (s) => s
  .replace(/\(\d+(?:\.\d+)?s\)/g, '')
  .replace(/\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?/g, '<time>')
  .replace(/\b\d{1,2}:\d\d:\d\d(?:\.\d+)?\b/g, '<time>')
  .replace(/\b\d{1,2}:\d\d(?:AM|PM)\b/g, '<time>')
  .replace(/\b\d+(?:\.\d+)?(?:ms|s)\b/g, '')
  .replace(/\b0x[0-9a-f]{6,}\b/g, '<addr>')
  .replace(/\b[0-9a-f]{16,}\b/g, '<hash>')
  .replace(/\s+/g, ' ').trim();

/**
 * Turn one output line into a finding key, or null when the line is not a finding. A key never
 * contains a line or column number, a duration or the worktree path.
 * @param {string} raw
 * @param {string[]} [roots] directories to replace with `<root>`
 * @returns {string|null}
 */
export function findingKey(raw, roots = []) {
  let line = raw.replace(ANSI, '').replace(/\r$/, '');
  for (const root of roots) line = line.split(root).join('<root>');
  line = line.trim();
  if (!line) return null;

  // A failed make target: `make: *** [tools/ci/ci.mk:42: fitness-profiles] Error 1`.
  const mk = /^make(?:\[\d+\])?: \*\*\* \[(?:[^\]]*?:\d+: )?([^\]\s]+)\]/.exec(line);
  if (mk) return `FAILED ${mk[1]}`;
  if (/^make(?:\[\d+\])?: /.test(line)) return null;

  const tool = toolKey(line);
  if (tool !== null) return tool;

  // A positioned finding: `path/file.go:12:3: message` (Go, vet, fitness checks, test log lines).
  const pos = /^([\w@.+~/<>-]+\.[A-Za-z][\w]*):\d+(?::\d+)?:\s*(.*)$/.exec(line);
  if (pos) return `${pos[1]}: ${stripTimes(pos[2])}`;

  const failTest = /^--- FAIL: (\S+)/.exec(line);
  if (failTest) return `FAIL ${failTest[1]}`;
  const failPkg = /^FAIL\s+(\S+)/.exec(line);
  if (failPkg) return `FAIL ${failPkg[1]}`;

  // Position-free fitness findings: the ADR checks end their rule with "fitness function)".
  if (/fitness function\)/.test(line)) return stripTemp(stripTimes(line));
  // fitness-merge-order (ADR-0012): `M5: FAIL T-1 (9f3c2ab01) merged before its dependency T-0 reached main` and
  // `M2: fail - failed or skipped: …`. The abbreviated sha names the commit, not the violation, so it comes out.
  const mo = /^(M[1-5]): (?:FAIL|fail)\b(.*)$/.exec(line);
  if (mo) return `${mo[1]}: FAIL${mo[2].replace(/ \([0-9a-f]{7,40}\)/g, '')}`;
  // `fitness-xyz: FAIL: …` / `fitness-xyz: [P1] …` but not a pass line, a progress line or a count summary.
  if (/^fitness-[\w-]+:/.test(line)) {
    if (FITNESS_QUIET.some((re) => re.test(line))) return null;
    return stripTemp(stripTimes(line));
  }

  // A rule tag followed by a colon: `<where> <check> [<rule>]: <message>` (fleetca, reports, keycustody,
  // the bound-test failures; `<where>` is path:line) and `<check> <where> [<rule>]: <message>` (audit,
  // tenancy, domainkeys; `<where>` is a table, a role or a path). Only the line numbers come out.
  const tagged = /^(\S.*?) (\[[^\]]+\]): (\S.*)$/.exec(line);
  if (tagged) return stripTemp(`${tagged[1].replace(/(\.[A-Za-z]\w*):\d+(?::\d+)?(?=\s|$)/g, '$1')} ${tagged[2]}: ${stripTimes(tagged[3])}`);

  // A finding on a whole file or object, no line: `docs/x.md: message`, `go.mod: F4 (ADR-0001 rule 4): …`,
  // `attr.sid: FF-SP6 [pslit] …`, `<scenario>/<case>: message`. The subject must look like a path or a
  // dotted name, so `go: downloading …` and `Error: …` are not findings.
  const bare = /^((?=[^\s:]*(?:\/|\.[A-Za-z]))[\w@.+~/<>-]+): (\S.*)$/.exec(line);
  if (bare) return stripTemp(`${bare[1]}: ${stripTimes(bare[2])}`);
  return null;
}

// ---- the non-fitness jobs of `make ci` (T-1470) --------------------------------------------------
// Each tool below prints its findings in its own shape. A key names the tool and the finding and drops
// everything that changes between two runs of an unchanged tree (positions, times, hashes, temp dirs).
// Shapes were recorded from the real tools (factory/test/fixtures/ci-output/).

/**
 * One line of tool output as a finding, or null. Block-shaped output (eslint, gofmt, vacuum, gitleaks,
 * go test names) is read by `extractFindings`, which needs the lines around it.
 * @param {string} line a trimmed line
 * @returns {string|null}
 */
function toolKey(line) {
  let m;
  // go test: a panic; a vitest failure; a package that failed to build or run is `FAIL pkg` below.
  if ((m = /^panic: (.*)$/.exec(line))) return `panic: ${stripTemp(stripTimes(m[1]))}`;
  if ((m = /^FAIL\s+(\S+\.(?:test|spec)\.\w+)\s+>\s+(.+)$/.exec(line))) return `vitest FAIL ${m[1]} > ${stripTimes(m[2])}`;
  if ((m = /^FAIL\s+(\S+\.(?:test|spec)\.\w+)(?:\s+\[.*)?$/.exec(line))) return `vitest FAIL ${m[1]}`;
  // tsc: `src/x.ts(12,5): error TS2322: msg`, and the --pretty form `src/x.ts:12:5 - error TS2322: msg`.
  if ((m = /^(\S+?)\(\d+,\d+\): (error|warning) (TS\d+): (.*)$/.exec(line)) || (m = /^(\S+?):\d+:\d+ - (error|warning) (TS\d+): (.*)$/.exec(line))) {
    // The web type check runs inside web/: name the repository path, so the culprit finder can tell which ticket changed it.
    if (m[2] === 'error' && /^(?:src|e2e|tests?)\//.test(m[1])) return stripTemp(`web/${m[1]}: ${m[3]}: ${stripTimes(m[4])}`);
    return `tsc ${m[1]}: ${m[2]} ${m[3]}: ${stripTimes(m[4])}`;
  }
  // prettier --check: `[error] src/x.ts: SyntaxError: …`. Its `[warn] <file>` lines count only inside its check output, which
  // `extractFindings` reads; another tool's `[warn]` line is not a finding.
  if ((m = /^\[error\] (\S+\.\w+): (.*?)(?: \(\d+:\d+\))?$/.exec(line))) return `prettier: ${m[1]}: ${stripTimes(m[2])}`;
  // vite build.
  if ((m = /^\[vite[^\]]*\]: (.*)$/.exec(line)) || (m = /^RollupError: (.*)$/.exec(line))) return `vite build: ${stripTemp(stripTimes(m[1]))}`;
  // python unittest (lab tests): the failure headers, one per failing test.
  if ((m = /^(FAIL|ERROR): (\S+) \(([\w.]+)\)(.*)$/.exec(line))) return `unittest ${m[1]}: ${m[3]}${m[4] ? ` ${stripTimes(m[4])}` : ''}`;
  // tools/ci/proof.sh: `PROOF FAILED: <gate and case> — <why>`.
  if ((m = /^PROOF FAILED: (.*)$/.exec(line))) return `ci-proof: ${stripTemp(stripTimes(m[1]))}`;
  // tools/ci/fuzz-target.sh and go test -fuzz.
  if ((m = /^fuzz-target: (\S+) FAILED in (\S+)(?: \(exit \d+\))?$/.exec(line))) return `fuzz-target: ${m[1]} FAILED in ${m[2]}`;
  if ((m = /^fuzz-target: (\S+) did not fuzz/.exec(line))) return `fuzz-target: ${m[1]} did not fuzz`;
  if ((m = /^Failing input written to (testdata\/fuzz\/\S+)$/.exec(line))) return `fuzz: failing input written to ${stripTimes(m[1])}`;
  // tools/ci/workflows-check.sh prints `<file>: <message>` (a bare finding below); only its own error is here.
  if ((m = /^workflows-check: (?!ok$)(.+)$/.exec(line))) return `workflows-check: ${stripTemp(m[1])}`;
  // tools/vulnscan: `<OSV>: called through <symbol> in <module> <version> (fixed in …)`, an allow entry past its
  // expiry or matching nothing, and a scan that did not finish. Its `N problem(s)` summary is not a finding.
  if ((m = /^((?:GO-\d{4}-\d+|GHSA(?:-[\w]+){3}|CVE-\d{4}-\d+)): (.*)$/.exec(line))) return `vuln-scan: ${m[1]}: ${stripTemp(stripTimes(m[2]))}`;
  if ((m = /^vuln-scan: (?!ok\b)(?!\d+ problem)(.+)$/.exec(line))) return `vuln-scan: ${stripTemp(stripTimes(m[1])).slice(0, 200)}`;
  // tools/gen/{proto,modules,api} -check: `gen-modules: <file> is stale or hand-edited: …`; their `is current` / `lists current (…)` / `wrote` lines are not findings.
  if ((m = /^(gen-(?:proto|modules|api)): (.+)$/.exec(line)) && !/\bis current\b|^module lists current \(|^wrote\b/.test(m[2])) return `${m[1]}: ${stripTemp(stripTimes(m[2]))}`;
  // The lab's shell tests: `FAIL: <what>`, `FAIL selftest: <what>`, `FAIL <case text>` (a Go package line has a tab).
  if ((m = /^FAIL: (.+)$/.exec(line))) return `lab-test: FAIL: ${stripTemp(stripTimes(m[1]))}`;
  if (!line.includes('\t') && (m = /^FAIL (\S+(?: \S+)+)$/.exec(line)) && !/\[(?:build|setup) failed\]$/.test(line)) return `lab-test: FAIL ${stripTemp(stripTimes(m[1]))}`;
  if ((m = /^([\w-]+): \d+ case\(s\) FAILED$/.exec(line))) return `lab-test: ${m[1]} has failing cases`;
  // tools/fitness/groupmember: `<file, directory or file:line> GM<n>: <message>`.
  if ((m = /^(\S+?)(?::\d+){0,2} (GM\d+): (\S.*)$/.exec(line))) return stripTemp(`${m[1]}: ${m[2]}: ${stripTimes(m[3])}`);
  // factory/lib/fitness-merge-order.mjs: M5 names the two tickets (the merge commit's hash differs on every candidate);
  // a bound part with no subtest at all. Its failed subtests are listed on one line, which `extractFindings` splits.
  if ((m = /^M5: FAIL (\S+) \([0-9a-f]+\) (merged before its dependency .+)$/.exec(line))) return `merge-order M5: ${m[1]} ${m[2]}`;
  if ((m = /^(M[1-4]): fail - (no \S+ subtest in .+)$/.exec(line))) return `merge-order ${m[1]}: ${m[2]}`;
  // go mod verify.
  if ((m = /^(\S+ \S+): (dir|zip) has been modified/.exec(line))) return `go mod verify: ${m[1]}: ${m[2]} has been modified`;
  return null;
}

// Progress and summary lines of the fitness tools; the same on `main` and the branch unless the change
// activates a check, which must not read as a new finding.
const FITNESS_QUIET = [
  /:\s*ok\b/,
  /\bok \(/,
  // A line that just ends in the bare word "ok" (no trailing "(" or following text), e.g. a
  // sub-check's own pass summary ("fitness-sso: FIT-SSO-2 static half ok"). `/:\s*ok\b/` and
  // `/\bok \(/` only catch "ok" right after a colon or right before "("; this catches it anywhere
  // else in the line, as long as nothing (but optional trailing whitespace) follows it.
  /\bok\s*$/,
  // fitness-stack's F2 cross-build matrix (-v): "... ok for linux/amd64 (tools/apitools)". Matches
  // the shape, not a hardcoded platform/dir list, so a new matrix entry needs no edit here.
  /\bok for \S+ \(/,
  // fitness-update-offline's own pass line: refusing a network call inside a --network none
  // container is the success case, not a finding.
  /container has no network \(connection refused, as required\)$/,
  /^fitness-[\w-]+:\s+activation table \(/,
  /\b\d+ (?:violation|problem|record)/,
  /^fitness-[\w-]+:\s+(?:inactive|pending)\b/,
  /^fitness-[\w-]+:\s+PostgreSQL \d+/,
  /\b\d+ of \d+ checks active\b/,
  /\bAG1-AG8 (?:in)?active\b/,
];

// Scratch directories differ on every run.
const stripTemp = (s) => s.replace(/\/tmp\/[\w.-]+/g, '<tmp>');

/**
 * Count the findings in a CI log.
 * @param {string} text
 * @param {string[]} [roots]
 * @returns {Map<string, number>}
 */
export function extractFindings(text, roots = []) {
  const found = new Map();
  const add = (key, n = 1) => { if (key !== null) found.set(key, (found.get(key) ?? 0) + n); };
  const clean = (s) => { for (const root of roots) s = s.split(root).join('<root>'); return s; };
  // T-1495: the output since the previous `make: ***` line belongs to the target that line names. When it
  // holds no recognised finding, the target's normalised last line stands in, so a changed failure is new.
  let recognised = 0;
  let last = null;
  let block = null; // the id of a `<id> … : FAIL` header whose indented lines are its violations
  let mode = null; // the open block of a tool that lists its findings under a heading, see below
  // vacuum prints its rule table even when it passes (warnings only), so the rows wait for its verdict, printed after the table.
  let rules = [];
  let linted = null; // the file whose ESLint messages follow (its path alone on a line, then indented `line:col  error  …`)
  let formatting = false; // inside Prettier's check output: `[warn] <file under web/>` lines until its closing sentence
  let scan = null; // gitleaks: which scan the next `leaks found` line belongs to
  let tests = []; // `--- FAIL:` names since the last package result: go test prints the package line after them
  const flushTests = (pkg) => {
    for (const t of tests) add(pkg ? `FAIL ${pkg} ${t}` : `FAIL ${t}`);
    tests = [];
  };
  for (const raw of text.split('\n')) {
    const line = raw.replace(ANSI, '').replace(/\r$/, '');
    if (linted !== null) {
      const m = ESLINT_MESSAGE.exec(line);
      if (m) {
        if (m[1] === 'error') {
          const ruled = /^(.*?)\s{2,}((?:@?[\w-]+\/)*[\w-]+)$/.exec(m[2].trim());
          add(stripTemp(ruled ? `${linted}: eslint ${ruled[2]}: ${stripTimes(ruled[1])}` : `${linted}: eslint: ${stripTimes(m[2])}`));
        }
        continue;
      }
      linted = null;
    }
    if (line.trim() === 'Checking formatting...') { formatting = true; continue; }
    if (formatting) {
      const unformatted = PRETTIER_FILE.exec(line);
      if (unformatted) { add(`web/${unformatted[1]}: prettier: not formatted`); continue; }
      formatting = false;
    }
    let rooted = line;
    for (const root of roots) rooted = rooted.split(root).join('<root>');
    const esFile = ESLINT_FILE.exec(rooted);
    if (esFile) { linted = esFile[1]; continue; }
    const trimmed = line.trim();
    const bound = /^(M[1-4]): fail - failed or skipped: (.+)$/.exec(line.trim());
    if (bound) { // one finding per failed or skipped subtest; the TAP number moves when a subtest is added
      for (const part of bound[2].split(' | ')) add(`merge-order ${bound[1]}: ${stripTimes(clean(part.trim().replace(/^(?:not )?ok \d+ - /, '')))}`);
      continue;
    }
    if (block !== null) {
      if (/^\s{2,}\S/.test(line)) {
        let body = trimmed.replace(/^[-*]\s+/, '');
        body = clean(body);
        add(stripTemp(`FAIL ${block}: ${stripTimes(body)}`));
        recognised++;
        continue;
      }
      block = null;
    }
    // Blocks of the tools that print a heading and then their findings.
    if (mode === 'gofmt') {
      const f = /^[\w@.+~/-]+\.go$/.exec(trimmed);
      if (f) { add(`gofmt-check: ${clean(f[0])} is not formatted`); continue; }
      mode = null;
    } else if (mode === 'tidy') {
      if (/^[-+]/.test(line) && !/^(?:---|\+\+\+)/.test(line)) { add(`go mod tidy: ${stripTimes(trimmed)}`); continue; }
      if (/^(?:---|\+\+\+|@@|\s)/.test(line) && trimmed) continue;
      mode = null;
    } else if (mode === 'vacuum') {
      // ` operation-tags                            2             ████`: a rule and how many times it fires.
      if (/^[─\s]+$/.test(line) && trimmed) continue; // the rule under the heading
      const r = /^\s*([a-z][\w-]*)\s+(\d+)\s+[█▓▒░\s]*$/.exec(line);
      if (r && r[1] !== 'total') { rules.push([`lint-api: ${r[1]}`, Number(r[2])]); continue; }
      if (r || !trimmed) { mode = null; continue; }
      mode = null;
    }
    if (/^gofmt: these files are not formatted/.test(trimmed)) { mode = 'gofmt'; continue; }
    if (/^--- go\.(?:mod|sum)(?:\s|$)/.test(trimmed)) { mode = 'tidy'; continue; }
    if (/^rule\s+violations\s+quality impact/.test(trimmed)) { mode = 'vacuum'; rules = []; continue; }
    // A passing report's rows are dropped. A report with no verdict at all still leaves its `FAILED lint-api` make line.
    const verdict = /^\|\s*\S+\s+(Failed|Passed)\b/u.exec(trimmed);
    if (verdict) { if (verdict[1] === 'Failed') for (const [key, n] of rules) add(key, n); rules = []; continue; }
    // gitleaks: `>> history scan` / `>> worktree scan …` (tools/secrets/scan.sh), then `WRN leaks found: N`.
    const heading = /^>> (history|worktree) scan/.exec(trimmed);
    if (heading) { scan = heading[1]; continue; }
    const leaks = /\bWRN\s+leaks found: (\d+)/.exec(trimmed);
    if (leaks) { add(scan ? `secrets-scan: leak found in the ${scan} scan` : 'secrets-scan: leak found', Number(leaks[1])); continue; }
    // go test: failing test names wait for the package line that follows them.
    const failed = /^--- FAIL: (\S+)/.exec(trimmed);
    if (failed) { tests.push(failed[1]); continue; }
    const pkg = /^(?:FAIL|ok)\s+(\S+)(?:\s|$)/.exec(trimmed);
    if (pkg && (line.includes('\t') || /^(?:ok)\s/.test(trimmed))) {
      const isFail = trimmed.startsWith('FAIL');
      flushTests(pkg[1]);
      if (isFail) add(findingKey(raw, roots));
      continue;
    }
    const header = FAIL_BLOCK.map((re) => re.exec(trimmed)).find(Boolean);
    if (header && !/^\s/.test(line)) { block = header[1]; continue; }
    const key = findingKey(raw, roots);
    if (key !== null && /^FAILED \S+$/.test(key) && /^\s*make(?:\[\d+\])?: \*\*\*/.test(line)) {
      if (recognised === 0 && last !== null) add(`${key}: ${last}`);
      recognised = 0;
      last = null;
      add(key);
      continue;
    }
    add(key);
    if (key !== null) recognised++;
    else if (line.trim() && !/^\s*make(?:\[\d+\])?: /.test(line)) {
      let l = line.trim();
      for (const root of roots) l = l.split(root).join('<root>');
      last = stripTemp(stripTimes(l)).replace(/\b\d+:\d+\b/g, "").replace(/:\d+(?::\d+)?(?=[:\s]|$)/g, "").replace(/\s+/g, " ").trim();
    }
  }
  flushTests(null);
  // With -O, make's error line can follow output that had no final newline; the anchored reading above misses it.
  for (const raw of text.split('\n')) {
    const line = raw.replace(ANSI, '').replace(/\r$/, '').trim();
    if (/^make(?:\[\d+\])?: /.test(line)) continue; // read above
    for (const target of failedByMake(line)) add(`FAILED ${target}`);
  }
  return found;
}

// ESLint's default output: the file's absolute path alone on an unindented line, then one indented line per message.
// Without this the gate saw only `FAILED lint-web`: it could not say which ticket was at fault, and while `main` failed
// that target for one reason, a branch's new lint error was invisible to the ratchet.
const ESLINT_FILE = /^<root>\/(\S+\.[cm]?[jt]sx?)$/;
const ESLINT_MESSAGE = /^\s+\d+:\d+\s+(error|warning)\s+(\S.*)$/;
// `prettier --check` (run in web/) names each unformatted file as `[warn] <path>`. The closing `[warn] Code style issues …`
// sentence has spaces and no extension, so it ends the block.
const PRETTIER_FILE = /^\[warn\] (\S+\.\w+)$/;

// Bumped when `extractFindings` starts reading more from a failing target, so a saved result of `main` that was read
// the older way is not compared with a result read the new way (see `readableRun`).
const FINDINGS_PARSER = 4;
const REREAD_TARGETS = new Set(['FAILED lint-web', 'FAILED fitness-group-member', 'FAILED fitness-merge-order']);
const readableRun = (hit) => hit.parser === FINDINGS_PARSER || !(hit.findings ?? []).some(([key]) => REREAD_TARGETS.has(key));

// A result that lists its violations indented under a heading: agent-host prints
// `A4  <what>: FAIL` and host prints `FAIL   <case>`, each then one indented line per violation.
const FAIL_BLOCK = [/^(\S+)\s+.*: FAIL$/, /^FAIL\s+(\S+)$/];

/**
 * The findings in `head` that `base` does not account for (multiset difference).
 * @param {Map<string, number>} base
 * @param {Map<string, number>} head
 * @returns {{key: string, extra: number, known: number}[]} sorted by key; `known` is how many copies the base already has
 */
export function newFindings(base, head) {
  const out = [];
  for (const [key, count] of head) {
    const known = base.get(key) ?? 0;
    const extra = count - known;
    if (extra > 0) out.push({ key, extra, known });
  }
  return out.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

/**
 * Findings that come from the repository's refs, not from the candidate's tree (T-1422). P7 lists
 * every branch of the checkout, and the scratch worktree shares the main repo's refs, so a branch
 * another session creates after the baseline was cached shows up as a finding the candidate "adds".
 * Such a finding is never new in the candidate-versus-baseline diff, unless the branch is the
 * candidate's own: a ticket branch that is not main or factory/T-NNNN is the candidate's violation.
 * P7 itself is untouched and keeps failing in CI on `main`.
 *
 * When every violation the profiles tool printed was excused, the `FAILED fitness-profiles` line its
 * make target adds is excused with them. Another profiles violation (the tool tags its lines
 * `(ADR-0002 fitness function)`) keeps it.
 * @param {Map<string, number>} found
 * @param {string[]} own the candidate's own branch names
 * `ownKeys` are the candidate's own branch findings: the caller removes them from the baseline too, so
 * they are new even when a baseline run, made after the branch existed, already lists them.
 * @returns {{kept: Map<string, number>, excused: string[], ownKeys: string[]}}
 */
export function excuseRefFindings(found, own = []) {
  const kept = new Map(found);
  const excused = [];
  const ownKeys = [];
  for (const key of found.keys()) {
    const m = REF_FINDING.exec(key);
    if (!m) continue;
    if (own.includes(m[1])) { ownKeys.push(key); continue; }
    kept.delete(key);
    excused.push(m[1]);
  }
  if (excused.length && ![...kept.keys()].some((k) => k.includes(PROFILES_TAG))) kept.delete(PROFILES_FAILED);
  return { kept, excused: excused.sort(), ownKeys };
}

const REF_FINDING = /^branch (\S+): P7 \(ADR-0002 fitness function\)/;
const PROFILES_TAG = '(ADR-0002 fitness function)'; // only tools/fitness/profiles prints it
const PROFILES_FAILED = 'FAILED fitness-profiles'; // the make target that runs P7 (tools/ci/ci.mk)

// ---- running the command -------------------------------------------------------------------

/**
 * Note how fast a log grows, so a step's time can be read back from it later (`factory/bin/gate-timing`).
 * Every two seconds, when the log has grown, one `<ms since start>\t<bytes>` line goes to `<log>.timing`
 * (about 30 KB for a 75-minute run). It only reads the log's size, never the gate's command, and any
 * failure to write the note is swallowed: it must never fail or slow a gate run.
 * @param {string} logFile
 * @param {string[]} argv
 * @param {number} [everyMs] sampling interval; a step's time is read to within this much
 * @returns {() => void} stop (takes one last sample)
 */
export function startLogTiming(logFile, argv, everyMs = 2000) {
  const file = `${logFile}.timing`;
  const t0 = Date.now();
  let last = -1;
  const sample = () => {
    try {
      const size = fs.statSync(logFile).size;
      if (size !== last) { last = size; fs.appendFileSync(file, `${Date.now() - t0}\t${size}\n`); }
    } catch { /* the note is best effort */ }
  };
  try { fs.writeFileSync(file, `# start ${t0}\n# argv ${argv.join(' ')}\n0\t0\n`); } catch { return () => {}; }
  const timer = setInterval(sample, everyMs);
  timer.unref();
  return () => { clearInterval(timer); sample(); };
}

/** The watchdog window in ms, 0 = off. @param {{stall_minutes?: number}} settings */
export const stallMs = (settings) => Math.round((settings.stall_minutes ?? 0) * 60_000);

/**
 * Run argv in cwd, both streams to `logFile`. Kills the whole process group on timeout or abort.
 * With `stallMs` a watchdog (lib/stallwatch.mjs) also kills it when nothing in its process tree moved for that long;
 * `stalled` is then true and the exit code means nothing: callers must treat it as "no verdict", like `timedOut`.
 * `onHalfWindow(note)` is called once per idle stretch when half the window has passed with no progress (to tune the window
 * from data). `stallEveryMs` and `stallProc` are for tests.
 * @returns {Promise<{code: number, timedOut: boolean, aborted: boolean, stalled: boolean, stallNote?: string}>}
 */
export function runLogged(argv, cwd, logFile, { timeoutMs, signal, env = process.env, timing = false, timingEveryMs, stallMs = 0, stallEveryMs, stallProc, onHalfWindow } = {}) {
  fs.mkdirSync(path.dirname(logFile), { recursive: true });
  const fd = fs.openSync(logFile, 'w');
  const stopTiming = timing ? startLogTiming(logFile, argv, timingEveryMs) : () => {};
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(argv[0], argv.slice(1), { cwd, env: { ...env, CI: '1' }, stdio: ['ignore', fd, fd], detached: true });
    } catch (err) {
      stopTiming();
      fs.closeSync(fd);
      reject(new FactoryError(`could not start ${argv[0]}: ${err.message}`));
      return;
    }
    let timedOut = false;
    let aborted = false;
    const killGroup = (sig) => signalGroup(child.pid, sig);
    const stop = () => { killGroup('SIGTERM'); setTimeout(() => killGroup('SIGKILL'), 15_000).unref(); };
    const timer = timeoutMs ? setTimeout(() => { timedOut = true; stop(); }, timeoutMs) : null;
    const onAbort = () => { aborted = true; stop(); };
    let stalled = false;
    let stallNote;
    let watchdog = null;
    if (stallMs > 0 && procAvailable(stallProc?.procRoot)) {
      const watch = new StallWatch({ rootPid: child.pid, logFile, ...stallProc });
      const every = stallEveryMs ?? Math.min(30_000, Math.max(20, stallMs / 4));
      let sampling = false;
      let halfSaid = false;
      watchdog = setInterval(async () => {
        if (aborted || timedOut || stalled || sampling) return; // a stop or the timeout already decided
        sampling = true;
        let seen;
        try { await watch.refresh(); seen = watch.sample(); } catch { return; } finally { sampling = false; } // a sampling error is never a hang
        if (aborted || timedOut || stalled) return;
        const note = `no progress for ${Math.round(seen.idleMs / 600) / 100} minutes (last progress: ${seen.why}; ${seen.treeSize} process(es) in the tree)`;
        if (seen.idleMs < stallMs / 2) halfSaid = false;
        else if (!halfSaid && seen.idleMs < stallMs) { halfSaid = true; try { onHalfWindow?.(note); } catch { /* a note only */ } }
        if (seen.idleMs >= stallMs) {
          stalled = true;
          stallNote = note;
          stop();
        }
      }, every);
      watchdog.unref();
    }
    signal?.addEventListener('abort', onAbort, { once: true });
    if (signal?.aborted) onAbort(); // stopped between two commands of a run: this one must not run its full length
    child.on('error', (err) => {
      stopTiming(); clearTimeout(timer); clearInterval(watchdog); signal?.removeEventListener('abort', onAbort); fs.closeSync(fd);
      reject(new FactoryError(`could not start ${argv[0]}: ${err.message}`));
    });
    child.on('close', (code) => {
      stopTiming(); clearTimeout(timer); clearInterval(watchdog); signal?.removeEventListener('abort', onAbort); fs.closeSync(fd);
      resolve({ code: code ?? -1, timedOut, aborted, stalled, stallNote, stallMinutes: stallMs / 60_000 });
    });
  });
}

/**
 * The error for a run the watchdog stopped as hung. It is the same kind as a timeout: the gate could not judge, nothing
 * merges and nothing is refused, and the dispatcher counts it in the no-verdict streak (gatestreak.mjs) and retries.
 */
export function stalledError(ctx, what, ran, log) {
  // The text up to ". Logs: " is the error class of the no-verdict streak (gatestreak.mjs `errorClass`), so it must not
  // carry anything that differs between stalls (the reason, the train, the log); that detail comes after it.
  const text = `pre-merge: the gate run was stopped as hung (no progress for ${ran.stallMinutes} minutes). Logs: ${log}. ${what}: ${ran.stallNote}`;
  try { appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text }); } catch { /* the event is a note; the error is the signal */ }
  return new FactoryError(text);
}

/** The half-window note of a watched run, as an event: `runLogged`'s `onHalfWindow`. */
export const halfWindowNote = (ctx, what) => (note) => appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `pre-merge: ${what} is half way to being stopped as hung: ${note}` });

export function readLog(file) {
  const size = fs.statSync(file).size;
  if (size <= MAX_LOG_BYTES) return fs.readFileSync(file, 'utf8');
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(MAX_LOG_BYTES);
    fs.readSync(fd, buf, 0, MAX_LOG_BYTES, size - MAX_LOG_BYTES);
    return buf.toString('utf8');
  } finally { fs.closeSync(fd); }
}

export function gateDir(ctx) { return path.join(ctx.stateDir, 'premerge'); }
/**
 * Environment for every command the gate runs. The gate gets a Go build cache of its own under the
 * state dir (T-2225): the default `~/.cache/go-build` is shared with every worker and any cleanup job,
 * and an entry vanishing from it mid-run fails the run with "could not import ... no such file", which
 * the gate then judges as real findings (T-0977: 343 phantom findings).
 */
export function gateEnv(ctx) {
  return {
    ...process.env,
    GOCACHE: path.join(ctx.stateDir, 'gocache'),
    // The gate's own pool of PostgreSQL test slots (internal/testlab/harnessdocker): it never queues behind
    // workers and quick checks. 12 is above what `make -j3 ci` runs at once with the split packages.
    ACTIVEDIQ_TEST_PG_POOL: 'gate',
    ACTIVEDIQ_TEST_PG_MAX: process.env.ACTIVEDIQ_GATE_PG_MAX || '12',
    ...(ctx.config?.dispatcher?.pre_merge?.test_pg_in_memory === true ? { ACTIVEDIQ_TEST_PG_TMPFS: '1' } : {}),
    ...ctx.gateExtraEnv,
  };
}

/** What workers, quick checks and the pre-done check take: the unnamed slot pool with the harness's defaults, never the gate's. */
export const WORKER_PG_SLOTS = Object.freeze({ ACTIVEDIQ_TEST_PG_POOL: '', ACTIVEDIQ_TEST_PG_MAX: '' });

const PHASES = ['quick', 'fitness', 'go', 'main'];

/**
 * The extra environment of a run of the light filter (the pre-screen and the train check): its phase limits, where it
 * notes finished phases and whether it may use Go's test cache. Never part of the full gate: put it on a copy of the
 * context (`gateExtraEnv`) for those runs only.
 */
export function lightEnv(ctx) {
  const s = preMergeSettings(ctx.config);
  const out = { ...WORKER_PG_SLOTS };
  if (s.prescreen_phase_minutes) {
    for (const k of PHASES) out[`LIGHT_MINUTES_${k.toUpperCase()}`] = String(s.prescreen_phase_minutes[k]);
    out.LIGHT_STATE = path.join(ctx.stateDir, 'lightfilter');
  }
  if (s.prescreen_go_cache) out.LIGHT_GO_CACHE = '1';
  return out;
}

/** What a run's log says was not checked (`light-incomplete …` lines): a run with any of them is never a pass. */
export function notChecked(text) {
  return [...text.matchAll(/^light-incomplete (.*)$/gm)].map((m) => m[1]);
}

export function scratchRoot(ctx) { return path.resolve(ctx.root, ctx.config.dispatcher.worktree_root, '.premerge'); }

/**
 * A tag unique to one gate invocation. Every scratch worktree and log name carries it (T-0696): with
 * fixed names (`cand-<ticket>`, `base-<sha>`) two overlapping runs — the dispatcher and a worker's
 * dry run, or an orphaned `make` left by a killed run — deleted each other's tree mid-run, and the
 * truncated output was judged and cached as main's baseline.
 */
export function runTag() { return `${process.pid}-${crypto.randomBytes(4).toString('hex')}`; }

/** @returns {Promise<string>} the identity (device:inode) of the new tree, for {@link assertTreeIntact} */
export async function addDetached(ctx, dir, ref) {
  fs.rmSync(dir, { recursive: true, force: true });
  await git(ctx.root, ['worktree', 'prune']);
  fs.mkdirSync(path.dirname(dir), { recursive: true });
  const added = await git(ctx.root, ['worktree', 'add', '--detach', dir, ref]);
  if (added.code !== 0) throw new FactoryError(`pre-merge: git worktree add failed: ${added.stderr.trim()}`);
  return treeIdentity(dir);
}

function treeIdentity(dir) {
  try { const st = fs.statSync(dir); return `${st.dev}:${st.ino}`; } catch { return null; }
}

/** A run whose tree was removed or replaced while it ran says nothing about the code: refuse to judge it. */
export function assertTreeIntact(dir, identity, log) {
  if (treeIdentity(dir) !== identity) {
    throw new FactoryError(`pre-merge: the scratch worktree ${dir} was removed or replaced while the command ran, so its output is not a verdict (${log})`);
  }
}

export async function dropWorktree(ctx, dir) {
  await removeScratchLab(ctx, dir);
  await git(ctx.root, ['worktree', 'remove', '--force', dir]);
  fs.rmSync(dir, { recursive: true, force: true });
  await git(ctx.root, ['worktree', 'prune']);
}

// ---- the baseline: findings of the gate command on main ---------------------------------------------

// KEY_VERSION is part of the tag: a cached baseline holds finding keys, so a change to how a line is
// keyed must not be compared with keys made the old way (that would read every old finding as new).
/** A command for a sentence: long variable values (package lists) are counted, not printed. */
export const shownArgv = (argv) => argv.map((a) => {
  const m = /^([A-Z_]+)=(.{60,})$/s.exec(a);
  return m ? `${m[1]}=<${m[2].split(/[\s,]+/).filter(Boolean).length} entries>` : a;
}).join(' ');

export const argvTag = (settings) => crypto.createHash('sha256').update(JSON.stringify([KEY_VERSION, settings.argv])).digest('hex').slice(0, 10);
const MAX_REUSE_CANDIDATES = 20;

/**
 * The paths under `roots` that gate files mention (T-1378). A change to a path nothing mentions is not
 * read by any gate job, so it cannot change what the gate command prints. Gate files are every tracked
 * file outside the roots, minus prose (`*.md`) and `.gitignore`. A mention is a path literal
 * (`knowledge/development/decisions`, a shell/Go/YAML string) or literals joined into one path
 * (`filepath.Join(root, "knowledge", "development", "decisions")`, `repo / "knowledge" / "business"`),
 * cut at the first glob character. A bare root name (`"knowledge"` in a skip list) is no mention.
 * A dependency on a mentioned path is assumed to cover everything below it.
 * @param {string} cwd
 * @param {string} tree tree-ish to scan
 * @param {string[]} roots
 * @returns {Promise<string[]>} sorted, de-duplicated
 */
export async function readSurface(cwd, tree, roots) {
  if (!roots.length) return [];
  const alt = roots.map((r) => r.replace(/[.]/g, '[.]')).join('|');
  const spec = ['.', ...roots.map((r) => `:(exclude)${r}`), ':(exclude,glob)**/*.md', ':(exclude).gitignore'];
  const grep = await git(cwd, ['grep', '-I', '-h', '-E', `(${alt})`, tree, '--', ...spec], { timeoutMs: 120_000 });
  if (grep.code > 1) throw new FactoryError(`pre-merge: could not scan ${tree} for gate inputs: ${grep.stderr.trim()}`);
  const out = new Set();
  const root = `(?:${roots.map((r) => r.replace(/[.]/g, '\\.')).join('|')})`;
  const literal = new RegExp(`(?<![\\w.-])(${root}/[\\w@.+~/*{}\\[\\]-]+)`, 'g');
  const joined = new RegExp(`(["'\`])(${root})\\1((?:\\s*[,/]\\s*(["'\`])[^"'\`,\\n]+\\4)+)`, 'g');
  const add = (m) => {
    const parts = [];
    for (const seg of m.replace(/[.,]+$/, '').split('/')) {
      if (/[*{}\[\]]/.test(seg)) break;
      if (seg) parts.push(seg);
    }
    if (parts.length >= 2) out.add(parts.join('/'));
  };
  for (const line of grep.stdout.split('\n')) {
    for (const m of line.matchAll(literal)) add(m[1]);
    for (const m of line.matchAll(joined)) {
      const tail = [...m[3].matchAll(/(["'`])([^"'`,\n]+)\1/g)].map((x) => x[2]);
      add([m[2], ...tail].join('/'));
    }
  }
  return [...out].sort();
}

/**
 * Whether every changed path is one the gate cannot read: under a reuse root and not at or below, nor
 * a parent of, a mentioned path.
 * @returns {{reusable: boolean, read: string[]}} `read`: the changed paths that the gate may read (first 10)
 */
export function classifyChanges(changed, roots, surface) {
  const read = changed.filter((p) => !roots.some((r) => p.startsWith(`${r}/`)) || surface.some((m) => p === m || p.startsWith(`${m}/`) || m.startsWith(`${p}/`)));
  return { reusable: read.length === 0, read: read.slice(0, 10) };
}

function cacheDir(ctx) { return gateDir(ctx); }

/** Write a cache entry whole and rename it into place, so a concurrent reader never parses half a file (T-0696). */
function writeWhole(file, value, run) {
  const tmp = `${file}.${run}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(value));
  fs.renameSync(tmp, file);
}

async function treeOf(ctx, rev) {
  const r = await git(ctx.root, ['rev-parse', '--verify', '-q', `${rev}^{tree}`]);
  return r.code === 0 ? r.stdout.trim() : null;
}

/**
 * Remember the result of the gate command on a tree. A run on the merge result is the baseline of the
 * next `main` when the merge lands as gated, so the next gate (the second half of a split train, the
 * next train) does not run it again.
 */
async function recordBaseline(ctx, settings, tree, result, name, startedAt, { replace = false } = {}) {
  if (!tree) return;
  const file = path.join(cacheDir(ctx), `baseline-tree-${tree.slice(0, 12)}-${argvTag(settings)}.json`);
  if (!replace && isCompleteEntry(file)) return;
  fs.mkdirSync(cacheDir(ctx), { recursive: true });
  // `complete`: every job of the command ran on this very tree (a merge result only gets here after a pass that made sure of it).
  writeWhole(file, { code: result.code, findings: [...result.findings], log: result.log, tree, from: name, parser: FINDINGS_PARSER, complete: true, ...(settings.partial ? { partial: true } : {}) }, runTag());
  dateAt(file, startedAt);
}

function isCompleteEntry(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')).complete === true; } catch { return false; }
}

// The daily refresh reads a saved result's file time. A check can depend on the date, so that time is when the run
// started: one that began before midnight UTC and ended after it must not count as today's (2026-12-01).
// Best effort, but a result that cannot be dated must not be saved: undated, it would pass for today's.
function dateAt(file, startedAt) {
  if (!startedAt) return;
  try { fs.utimesSync(file, startedAt, startedAt); } catch { fs.rmSync(file, { force: true }); }
}

/** Cached runs of the gate command (this argv), newest first, each with its tree. */
async function cachedRuns(ctx, settings) {
  const tag = argvTag(settings);
  const dir = cacheDir(ctx);
  let names;
  try { names = fs.readdirSync(dir).filter((n) => n.startsWith('baseline-') && n.endsWith(`-${tag}.json`)); } catch { return []; }
  const entries = [];
  const today = (ctx.now?.() ?? new Date()).toISOString().slice(0, 10);
  for (const n of names) {
    try {
      const file = path.join(dir, n);
      if (settings.baseline_daily_refresh && new Date(fs.statSync(file).mtimeMs).toISOString().slice(0, 10) !== today) continue; // made on an earlier UTC day
      const hit = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (!readableRun(hit)) continue;
      const tree = hit.tree ?? await treeOf(ctx, n.split('-')[1]);
      if (tree) entries.push({ hit, tree, mtime: fs.statSync(file).mtimeMs, name: n.replace(/^baseline-|\.json$/g, '') });
    } catch { /* unreadable cache entry */ }
  }
  return entries.sort((a, b) => b.mtime - a.mtime);
}

/**
 * The findings of a complete gate run (`settings.argv`, e.g. `make ci`) on exactly `sha`'s tree, or null
 * when none was saved (T-2618). Only a result marked `complete` counts: a saved result may also be a red run of
 * `main` whose failed jobs held others back, or one carried over from another tree and corrected by a check of
 * a few targets (`checkBaselineOnMain`). The post-merge verify uses it to avoid running the same sha twice.
 * @returns {Promise<{findings: Map<string, number>, log: string, name: string}|null>}
 */
export async function completeBaselineFor(ctx, settings, sha) {
  const tree = await treeOf(ctx, sha);
  if (!tree) return null;
  const hit = (await cachedRuns(ctx, settings)).find((e) => e.tree === tree && e.hit.complete === true && !e.hit.partial);
  return hit ? { findings: new Map(hit.hit.findings), log: hit.hit.log, name: hit.name } : null;
}

const asBaseline = (e, note, extra = {}) => ({ code: e.hit.code, findings: new Map(e.hit.findings), log: e.hit.log, note, tree: e.tree, complete: e.hit.complete === true, ...extra });

/** The paths that differ between a cached run's tree and `mainTree`, or null when the tree object is gone (gc). */
async function changedPaths(ctx, from, to) {
  const diff = await git(ctx.root, ['diff', '--name-only', '--no-renames', '-z', from, to], { timeoutMs: 120_000 });
  return diff.code === 0 ? diff.stdout.split('\0').filter(Boolean) : null;
}

// Under factory/, only these hold no code the gate runs. The rest (lib, bin, test, config) is read by
// the factory's own tests that `make fitness` runs, so a move there always discards a verdict even when
// the baseline-reuse rule would call it unread.
const FACTORY_UNREAD = ['factory/reports/', 'factory/handoffs/', 'factory/demos/'];

/**
 * Did `main` move between `fromSha` (what a gate verdict was judged on) and `toSha` only in files no gate
 * job reads? Same test as baseline reuse (`classifyChanges` over the paths a gate file mentions), made
 * stricter for factory/: only reports, handoffs and demos count as unread there.
 * @param {object} ctx
 * @param {object} settings preMergeSettings
 * @param {string} fromSha
 * @param {string} toSha
 * @returns {Promise<{unread: boolean, files: string[], read: string[]}>} `unread` is false when the diff cannot be read
 */
export async function unreadMove(ctx, settings, fromSha, toSha) {
  const files = await changedPaths(ctx, fromSha, toSha);
  if (!files) return { unread: false, files: [], read: ['(could not diff the two commits)'] };
  const factoryRead = files.filter((p) => p.startsWith('factory/') && !FACTORY_UNREAD.some((d) => p.startsWith(d)));
  if (factoryRead.length) return { unread: false, files, read: factoryRead.slice(0, 10) };
  const roots = settings.baseline_reuse_roots;
  const surface = await readSurface(ctx.root, toSha, roots);
  const v = classifyChanges(files, roots, surface);
  return { unread: v.reusable && files.length > 0, files, read: v.read };
}

/**
 * A cached run of the gate command that stands for `mainTree`: one on the same tree, or the newest
 * one on a tree that differs only in files the gate does not read.
 * @returns {Promise<null | {code: number, findings: Map<string, number>, log: string, note: string}>}
 */
async function reusableBaseline(ctx, settings, mainTree, entries) {
  const same = entries.find((e) => e.tree === mainTree);
  if (same) return asBaseline(same, `reused the cached run on the same tree (${same.name})`);
  const roots = settings.baseline_reuse_roots;
  if (!roots.length) return null;
  let surface = null;
  for (const e of entries.slice(0, MAX_REUSE_CANDIDATES)) {
    const changed = await changedPaths(ctx, e.tree, mainTree);
    if (!changed || changed.some((p) => !roots.some((r) => p.startsWith(`${r}/`)))) continue;
    surface ??= await readSurface(ctx.root, mainTree, roots);
    if (classifyChanges(changed, roots, surface).reusable) {
      return asBaseline(e, `reused the cached run ${e.name}: ${changed.length} path(s) changed since, none read by a gate job (${roots.join(', ')} only, no gate file mentions them)`);
    }
  }
  return null;
}

/** The cached run closest to `mainTree` (fewest changed paths): a stale stand-in when a fresh run cannot finish. */
async function nearestBaseline(ctx, mainTree, entries) {
  let best = null;
  for (const e of entries.slice(0, MAX_REUSE_CANDIDATES)) {
    const changed = await changedPaths(ctx, e.tree, mainTree);
    if (changed && (!best || changed.length < best.changed)) best = { e, changed: changed.length };
  }
  return best;
}

/**
 * The findings (and exit code) of the gate command on `main`: reused (see `reusableBaseline`) or run
 * fresh and cached per commit and argv. A fresh run that times out falls back to the nearest cached
 * run, marked `stale`: the caller may only pass with it (T-1378: a baseline that cannot finish must
 * not make the queue retry two hours of CI forever).
 * @returns {Promise<{code: number, findings: Map<string, number>, log: string, cached: boolean, stale?: boolean, note: string}>}
 */
async function baseline(ctx, settings, mainSha, mainTree, { signal }) {
  const tag = argvTag(settings);
  const cache = path.join(gateDir(ctx), `baseline-${mainSha.slice(0, 12)}-${tag}.json`);
  const entries = await cachedRuns(ctx, settings);
  const reused = await reusableBaseline(ctx, settings, mainTree, entries);
  if (reused) return { ...reused, cached: true };
  const run = runTag();
  const dir = path.join(scratchRoot(ctx), `base-${mainSha.slice(0, 12)}-${run}`);
  const log = path.join(gateDir(ctx), `baseline-${mainSha.slice(0, 12)}-${tag}-${run}.log`);
  const identity = await addDetached(ctx, dir, mainSha);
  try {
    const startedAt = new Date();
    const ran = await runLogged(settings.argv, dir, log, { timeoutMs: settings.timeout_minutes * 60_000, signal, env: gateEnv(ctx), timing: true, stallMs: stallMs(settings), onHalfWindow: halfWindowNote(ctx, 'the baseline run on main') });
    if (ran.aborted) throw new FactoryError(`pre-merge: the baseline run on main was stopped (${log})`);
    if (ran.stalled) throw stalledError(ctx, 'the baseline run on main', ran, log);
    if (ran.timedOut) {
      const near = await nearestBaseline(ctx, mainTree, entries);
      const why = `the baseline run on main ${mainSha.slice(0, 12)} timed out after ${settings.timeout_minutes} minutes (${log})`;
      if (!near) throw new FactoryError(`pre-merge: ${why} and no cached baseline exists to stand in for it`);
      return asBaseline(near.e, `${why}; the nearest cached run ${near.e.name} (${near.changed} path(s) differ) stands in, so the merge result can pass but not be refused`, { cached: true, stale: true, staleOf: near.e.name });
    }
    assertTreeIntact(dir, identity, log);
    assertNotKilled(ran, `the baseline run on main ${mainSha.slice(0, 12)}`, log);
    const missing = notChecked(readLog(log));
    if (missing.length) throw new FactoryError(`pre-merge: the run on main did not check everything, so there is no baseline and no verdict. Logs: ${log}. ${missing.join('; ')}`);
    let code = ran.code;
    let findings = extractFindings(readLog(log), [fs.realpathSync(dir), dir]);
    let note = `ran a fresh baseline on ${mainSha.slice(0, 12)}`;
    const killed = killedJobs(readLog(log));
    if (killed.length) { // run the failed jobs again: a baseline is never built from a job that did not finish
      const again = await retryFailedJobs(ctx, settings, dir, findings, log, [], { signal });
      assertTreeIntact(dir, identity, again.log);
      findings = again.confirmed;
      if (!findings.size && again.failed) throw killedError(`the re-run of ${killed.join(', ')} on main failed with nothing readable`, again.log);
      if (!findings.size) code = 0;
      note += `; ${killed.join(', ')} was killed by a signal there and was run again`;
    }
    const complete = ran.code === 0 || settings.argv[0] !== 'make' || await ranEveryJob(ctx, settings, dir, ran.code, log, { signal });
    writeWhole(cache, { code, findings: [...findings], log, tree: mainTree, parser: FINDINGS_PARSER, complete, ...(settings.partial ? { partial: true } : {}) }, run);
    dateAt(cache, startedAt);
    return { code, findings, log, cached: false, note };
  } finally {
    await dropWorktree(ctx, dir);
  }
}

/** Whether a red `make -k` run left no job of its goals unrun. Anything that cannot be told counts as no. */
async function ranEveryJob(ctx, settings, dir, code, log, { signal }) {
  const text = readLog(log).replace(ANSI, '');
  const failed = failedByMake(text);
  if (unfinishedRun(text, code, { jobsAreGoals: Boolean(settings.partial) }) || !failed.length) return false;
  const db = await readMakeDatabase(ctx, dir, log, { signal });
  const goals = settings.argv.slice(1).filter((a) => !a.startsWith('-') && !a.includes('='));
  return Boolean(db && goals.length && goals.every((g) => db.has(g))) && !skippedJobs(db, failed, goals).length;
}

// ---- a saved result of main cannot convict unchecked ------------------------------------------------

// Make targets cheap and deterministic enough to run again on `main` before a refusal. No test, fuzz or lab target.
const CHECKABLE_TARGET = /^(?:fitness-(?![\w-]*(?:fuzz|nightly))[\w-]+|ci-proof|gen(?:-[\w-]+)?-check|lint-[\w-]+|workflows-check)$/;

/**
 * Whether a finding is a Go test's, or quotes one (a bound test inside a fitness check). Such a finding can be flaky,
 * so one run of `main` that shows it too proves nothing.
 * @param {string} key
 */
export function isGoTestFinding(key) {
  return /^FAILED (?:test|test-go|prescreen-gotests)$/.test(key)
    || /^FAIL [^\s:]+(?: [^\s:]+)?$/.test(key) // `FAIL pkg`, `FAIL pkg TestX`; a fitness block is `FAIL A4: …`
    || /_test\.go: |^panic: |^fuzz(?:-target)?: |\bgo test\b|\bTest[A-Z_]\w*/.test(key);
}

/**
 * About to refuse on the strength of a saved result of `main`: run the checkable targets that failed on the merge
 * result on `main`'s own tree. A finding `main` shows at least as often is excused, and the saved result is corrected
 * (`base` is updated and written for `mainTree`). Returns the findings that are still new; `base.checkNote` says what was
 * done. A check that cannot finish throws: nobody is refused on an unchecked result.
 * @returns {Promise<{key: string, extra: number, known: number}[]>}
 */
async function checkBaselineOnMain(ctx, settings, { mainSha, mainTree, base, seen, fresh, signal }) {
  if (!base.cached || base.stale || settings.argv[0] !== 'make') return fresh; // a run made just now needs no second one
  const suspects = fresh.filter((f) => !isGoTestFinding(f.key));
  let targets = [...seen.keys()].map((k) => /^FAILED (\S+)$/.exec(k)?.[1]).filter((t) => t && CHECKABLE_TARGET.test(t));
  if (!suspects.length || !targets.length) return fresh;
  const run = runTag();
  const dir = path.join(scratchRoot(ctx), `check-${mainSha.slice(0, 12)}-${run}`);
  const log = path.join(gateDir(ctx), `main-check-${mainSha.slice(0, 12)}-${run}.log`);
  const identity = await addDetached(ctx, dir, mainSha);
  try {
    const db = await readMakeDatabase(ctx, dir, log, { signal });
    if (db) targets = targets.filter((t) => db.has(t)); // a target the branch adds is not on main
    if (!targets.length) return fresh;
    const argv = ['make', ...makeFlags(settings.argv), ...targets];
    const what = `the check of ${targets.join(', ')} on main ${mainSha.slice(0, 12)} before a refusal`;
    const startedAt = new Date();
    const ran = await runLogged(argv, dir, log, { timeoutMs: settings.timeout_minutes * 60_000, signal, env: gateEnv(ctx), timing: true, stallMs: stallMs(settings), onHalfWindow: halfWindowNote(ctx, what) });
    if (ran.aborted) throw new FactoryError(`pre-merge: ${what} was stopped (${log})`);
    if (ran.stalled) throw stalledError(ctx, what, ran, log);
    if (ran.timedOut) throw new FactoryError(`pre-merge: a check of main before a refusal timed out, so there is no verdict. Logs: ${log}. ${what}`);
    assertTreeIntact(dir, identity, log);
    assertNotKilled(ran, what, log);
    const text = readLog(log);
    const killed = killedJobs(text);
    if (killed.length) throw killedError(`${killed.join(', ')} was killed in ${what}`, log);
    if (ran.code !== 0) {
      const failed = topFailedJobs(text);
      if (ran.code !== 2 || !failed.length || failed.some((t) => !targets.includes(t)) || NO_RULE.test(text)) {
        throw new FactoryError(`pre-merge: a check of main before a refusal did not run to its end, so there is no verdict. Logs: ${log}. ${what}`);
      }
    }
    const { kept: shown } = excuseRefFindings(extractFindings(text, [fs.realpathSync(dir), dir]), []);
    const excused = new Set(suspects.filter((f) => (shown.get(f.key) ?? 0) >= f.known + f.extra).map((f) => f.key));
    let corrected = 0;
    for (const [key, count] of shown) {
      if (isGoTestFinding(key) || count <= (base.findings.get(key) ?? 0)) continue;
      base.findings.set(key, count);
      corrected++;
    }
    let note = `; checked ${targets.join(', ')} on ${ctx.config.dispatcher.main_branch}: ${excused.size} of the finding(s) are there too`;
    if (corrected) {
      if (base.code === 0) base.code = ran.code;
      const file = path.join(cacheDir(ctx), `baseline-tree-${mainTree.slice(0, 12)}-${argvTag(settings)}.json`);
      // Only a few targets ran here: the result is complete only when what it corrects was a complete run of this very tree.
      const complete = base.complete === true && base.tree === mainTree;
      writeWhole(file, { code: base.code, findings: [...base.findings], log, tree: mainTree, from: `check of ${mainSha.slice(0, 12)}`, parser: FINDINGS_PARSER, complete, ...(settings.partial ? { partial: true } : {}) }, run);
      dateAt(file, startedAt);
      note += ` and the saved result was corrected (${corrected} finding(s))`;
      appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `pre-merge: the saved result of ${ctx.config.dispatcher.main_branch} ${mainSha.slice(0, 12)} lacked ${corrected} finding(s) that ${targets.join(', ')} show there now; corrected (${log})` });
    }
    base.checkNote = `${base.checkNote ?? ''}${note}`;
    return fresh.filter((f) => !excused.has(f.key));
  } finally {
    await dropWorktree(ctx, dir);
  }
}

// ---- a partial gate (ADR-0012 amendment A1) --------------------------------------------------------

/** make's flags and variable settings: what a re-run of some of the jobs has to keep to run the same thing. */
const makeFlags = (argv) => argv.slice(1).filter((a) => a.startsWith('-') || a.includes('='));

/**
 * The settings a merge result in `dir` is judged with: those given, or a copy whose command runs only what the change
 * can affect. `partial` then holds the plan and the full command. Anything unclear, and a red or unfinished full run of
 * `main` (`state/affected-gate.json`), leaves the full command.
 */
async function affectedSettings(ctx, settings, dir, mainSha) {
  const { fallback } = readAffectedState(ctx);
  if (fallback) return { ...settings, gateNote: `full gate: ${fallback.reason}` };
  let plan;
  try {
    plan = await (ctx.planAffected ?? planInChild)({ dir, base: mainSha, argv: settings.argv, learned: readLearned(ctx) });
  } catch (err) {
    return { ...settings, gateNote: `full gate: what the change affects could not be worked out (${String(err.message).split('\n')[0].slice(0, 200)})` };
  }
  if (plan.full) return { ...settings, gateNote: describePlan(plan) };
  return { ...settings, argv: plan.argv, partial: { plan, fullArgv: settings.argv }, gateNote: describePlan(plan) };
}

/** Whether main's Makefiles at `sha` have a rule for `target` (a job the branch adds cannot be run there). */
async function hasTarget(ctx, sha, target) {
  const r = await git(ctx.root, ['grep', '-q', '-E', `^([A-Za-z0-9_%-]+ )*${target.replace(/[^\w-]/g, '')}( [A-Za-z0-9_%-]+)*:`, sha, '--', 'Makefile', '*.mk']);
  return r.code === 0;
}

/**
 * The narrowed command for `main` when a partial gate fails: the jobs that failed (and those they held back), and of
 * `test-go` only the tests that failed. Null when that cannot be read from the log. `{argv: null}`: main has none of it.
 */
export async function mainArgvFor(ctx, settings, dir, mainSha, log, { signal } = {}) {
  const text = readLog(log).replace(ANSI, '');
  const failed = killedJobs(text).length ? [] : topFailedJobs(text);
  if (!failed.length || unfinishedRun(text, 2, { jobsAreGoals: true })) return null;
  const db = await readMakeDatabase(ctx, dir, log, { signal });
  if (!db) return null;
  const goals = settings.argv.slice(1).filter((a) => !a.startsWith('-') && !a.includes('='));
  const wanted = [...failed, ...skippedJobs(db, failed, goals)];
  if (wanted.some((t) => !goals.includes(t))) return null;
  const targets = [];
  for (const t of goals) if (wanted.includes(t) && await hasTarget(ctx, mainSha, t)) targets.push(t);
  let vars = settings.argv.slice(1).filter((a) => a.includes('=') && !a.startsWith('GO_TEST_'));
  if (targets.includes(GO_TEST_TARGET)) {
    const tests = failedGoTests(outputOfFailedTarget(text, GO_TEST_TARGET));
    const module = /^module\s+(\S+)/m.exec((await git(ctx.root, ['show', `${mainSha}:go.mod`])).stdout)?.[1];
    if (!tests.size || !module) return null;
    const whole = [];
    const some = [];
    const names = new Set();
    for (const [pkg, failedNames] of tests) {
      if (!GO_PKG.test(pkg) || !pkg.startsWith(`${module}/`)) return null;
      const rel = pkg.slice(module.length + 1);
      const there = await git(ctx.root, ['ls-tree', '--name-only', mainSha, `${rel}/`]);
      if (!there.stdout.split('\n').some((f) => f.endsWith('_test.go'))) continue; // new with the branch
      if (!failedNames.size) { whole.push(`./${rel}`); continue; }
      if ([...failedNames].some((n) => !GO_TEST_NAME.test(n))) return null;
      some.push(`./${rel}`);
      for (const n of failedNames) names.add(n);
    }
    if (whole.length || some.length) vars = [...vars, `GO_TEST_PKGS=${whole.sort().join(' ')}`, `GO_TEST_ONLY=${[...names].sort().join(',')}`, `GO_TEST_ONLY_PKGS=${some.sort().join(' ')}`];
    else targets.splice(targets.indexOf(GO_TEST_TARGET), 1);
  }
  if (!targets.length) return { argv: null };
  return { argv: ['make', ...settings.argv.slice(1).filter((a) => a.startsWith('-')), ...vars, ...targets] };
}

/**
 * What `main` shows, for a partial gate: a saved run of the full command that stands for main's tree (it ran everything
 * this one did), or main run on the failed jobs only. `narrow`: so the second.
 */
async function partialBaseline(ctx, settings, dir, mainSha, mainTree, log, { signal }) {
  const full = { ...settings, argv: settings.partial.fullArgv };
  const saved = await reusableBaseline(ctx, full, mainTree, await cachedRuns(ctx, full));
  if (saved) return { ...saved, cached: true };
  const narrow = await mainArgvFor(ctx, settings, dir, mainSha, log, { signal });
  if (!narrow) return baseline(ctx, settings, mainSha, mainTree, { signal });
  if (!narrow.argv) return { code: 0, findings: new Map(), log, cached: false, note: 'main has none of the jobs and tests that failed', narrow: true, tree: mainTree };
  const result = await baseline(ctx, { ...settings, argv: narrow.argv }, mainSha, mainTree, { signal });
  return { ...result, narrow: true, note: `${result.note} (only what failed: ${shownArgv(narrow.argv)})` };
}

/**
 * Whether every one of these findings is a line some failed job of the log printed (so the narrowed run of main covers
 * it). `roots` are the paths of the scratch tree, taken out of the lines as they are out of the findings. What counts is
 * everything printed up to the last failure the outer make reports: a job's block can hold the failure of a make it ran
 * itself, and what it printed before that is its own (2026-12-03: both cost a second, whole run of main).
 */
function fromFailedJobs(findings, log, roots) {
  const lines = readLog(log).replace(ANSI, '').split('\n');
  const reports = lines.map((line, at) => ({ at, f: makeFailures(line)[0] })).filter((r) => r.f);
  const top = topLevel(reports.map((r) => r.f));
  const last = reports.filter((r) => r.f.level === top).at(-1)?.at ?? 0;
  const seen = extractFindings(lines.slice(0, last).join('\n'), roots);
  return findings.every((f) => seen.has(f.key) || f.key.startsWith('FAILED '));
}

// ---- the full run of main behind a partial gate -----------------------------------------------------

/**
 * Finish a run of the full command on `main` (the safety net of the affected-only gate) the way a gate finishes its
 * own: run the jobs a failed one held back, run what failed once more before believing a finding the last good run did
 * not have, and save the result as the full result of this tree for later gates. Throws when there is no verdict.
 *
 * @param {object} run `{dir, sha, argv, ran: {code}, log, accepted: Map|null, startedAt, signal}`; `accepted`: the
 *   findings of the last good full run (null: there is none, so nothing is new); `replace`: this is a second run of a red
 *   commit, and its result takes the place of the saved one
 * @returns {Promise<{findings: Map<string, number>, fresh: string[], dropped: string[]}>}
 */
export async function settleFullRun(ctx, { dir, sha, argv, ran, log, accepted, replace = false, startedAt, signal }) {
  const gate = preMergeSettings(ctx.config);
  const settings = { ...gate, argv, retry_failed_jobs: true };
  const roots = [fs.realpathSync(dir), dir];
  let findings = excuseRefFindings(extractFindings(readLog(log), roots), []).kept;
  let complete = ran.code === 0;
  if (ran.code !== 0 && argv[0] === 'make') {
    const text = readLog(log).replace(ANSI, '');
    const why = unfinishedRun(text, ran.code);
    if (why) throw new FactoryError(`full run of ${shortRev(sha)}: ${why} (${log})`);
    const db = await readMakeDatabase(ctx, dir, log, { signal });
    const goals = argv.slice(1).filter((a) => !a.startsWith('-') && !a.includes('='));
    if (!db || !goals.every((g) => db.has(g))) throw new FactoryError(`full run of ${shortRev(sha)}: make's database cannot be read to tell which jobs never ran (${log})`);
    const held = skippedJobs(db, failedByMake(text), goals);
    complete = !held.length;
    if (held.length) {
      const log2 = log.replace(/\.log$/, '-skipped.log');
      const second = await runLogged(['make', ...makeFlags(argv), ...held], dir, log2, { timeoutMs: gate.timeout_minutes * 60_000, signal, env: gateEnv(ctx), stallMs: stallMs(gate) });
      if (second.aborted || second.timedOut || second.stalled) throw new FactoryError(`full run of ${shortRev(sha)}: the jobs behind its failed jobs did not finish (${log2})`);
      assertNotKilled(second, `the jobs behind the failed jobs of the full run of ${shortRev(sha)}`, log2);
      const text2 = readLog(log2).replace(ANSI, '');
      const why2 = second.code === 0 ? null : unfinishedRun(text2, second.code, { jobsAreGoals: true });
      if (why2 || killedJobs(text2).length) throw new FactoryError(`full run of ${shortRev(sha)}: the jobs behind its failed jobs did not run to their end (${log2})`);
      findings = mergeFindings(findings, excuseRefFindings(extractFindings(text2, roots), []).kept);
    }
  }
  const known = accepted ?? findings;
  let fresh = newFindings(known, findings);
  let dropped = [];
  if (fresh.length) {
    const again = await retryFailedJobs(ctx, settings, dir, findings, log, [], { signal });
    if (again) {
      findings = again.confirmed;
      dropped = again.dropped;
      fresh = newFindings(known, findings);
      complete &&= !again.seenOnce && Boolean(again.confirmed.size || !again.failed);
    }
  }
  // Only a run of exactly the gate's command, with every job run, may stand for it.
  if (complete && argvTag({ argv }) === argvTag(gate)) {
    const tree = await treeOf(ctx, sha);
    await recordBaseline(ctx, gate, tree, { code: findings.size ? ran.code : 0, findings, log }, 'full run of main', startedAt, { replace });
  }
  return { findings, fresh: fresh.map((f) => f.key), dropped };
}

const shortRev = (sha) => sha.slice(0, 12);

// ---- migration numbering (T-1067) -----------------------------------------------------------------

const NUMBERED = /^(\d+)(_.+)$/;

/**
 * Which migrations the branch added with a number `main` already uses, and the free number each
 * should take. Pure: `mainNames` are the file names on main, `addedNames` the ones the branch added.
 * @param {string[]} mainNames
 * @param {string[]} addedNames
 * @returns {{from: string, to: string}[]}
 */
export function planRenumber(mainNames, addedNames) {
  const num = (n) => { const m = NUMBERED.exec(n); return m ? { n: Number(m[1]), width: m[1].length, rest: m[2] } : null; };
  const used = new Set();
  let max = 0;
  for (const name of mainNames) { const p = num(name); if (p) { used.add(p.n); max = Math.max(max, p.n); } }
  const parsed = addedNames.map((name) => ({ name, p: num(name) })).filter((x) => x.p).sort((a, b) => a.p.n - b.p.n || (a.name < b.name ? -1 : 1));
  const out = [];
  const taken = new Set(used);
  for (const { name, p } of parsed) {
    if (!taken.has(p.n)) { taken.add(p.n); max = Math.max(max, p.n); continue; }
    max += 1;
    taken.add(max);
    out.push({ from: name, to: `${String(max).padStart(p.width, '0')}${p.rest}` });
  }
  return out;
}

/**
 * Apply a renumber plan to the working tree in `dir` (git-mv each colliding migration to its free
 * number) and rewrite every reference to the old file's stem in the files this merge touched
 * (`mainSha`..HEAD), so a test or comment naming the migration does not go stale — the same two
 * steps the blocked note (`blockedNote`) has always told a human to do by hand. Pure mechanical
 * step: does not commit. Returns false (nothing staged) when the plan is empty or a `git mv` fails.
 * @param {string} dir
 * @param {{from: string, to: string}[]} plan
 * @param {string} migrationsDir
 * @param {string} mainSha
 * @returns {Promise<boolean>}
 */
export async function applyMigrationRenumber(dir, plan, migrationsDir, mainSha) {
  if (!plan.length) return false;
  const stem = (name) => name.replace(/\.sql$/, '');
  const touched = (await git(dir, ['diff', '--name-only', mainSha, 'HEAD'])).stdout.split('\n').map((l) => l.trim()).filter(Boolean);
  for (const { from, to } of plan) {
    const fromPath = `${migrationsDir}/${from}`;
    const toPath = `${migrationsDir}/${to}`;
    const mv = await git(dir, ['mv', fromPath, toPath]);
    if (mv.code !== 0) return false;
    const fromStem = stem(from);
    const toStem = stem(to);
    for (const file of touched) {
      if (file === fromPath) continue; // already moved
      const abs = path.join(dir, file);
      if (!fs.existsSync(abs) || !fs.statSync(abs).isFile()) continue;
      let text;
      try { text = fs.readFileSync(abs, 'utf8'); } catch { continue; } // binary or unreadable: leave it
      if (!text.includes(fromStem)) continue;
      fs.writeFileSync(abs, text.split(fromStem).join(toStem));
      const add = await git(dir, ['add', '--', file]);
      if (add.code !== 0) return false;
    }
  }
  return true;
}

/**
 * Run the numbering check on the merge result in `dir`. On failure, try the one-shot fix the
 * blocked note has always described (renumber the clashing file, fix references, re-run): two
 * parallel branches racing for the same next migration number is the expected case (T-1067's own
 * comment), not a defect in either branch, so there is nothing for a human to design — just apply
 * the plan `planRenumber` already computes and check the result is still green. Returns a `blocked`
 * verdict when it fails and the fix did not clear it (naming the number to renumber to), or
 * `{seconds, renumbered}` when it passes (`renumbered` is the plan actually applied, or null when
 * none was needed). A check that cannot run throws.
 */
async function checkMigrationNumbering(ctx, settings, dir, mainSha, subject, { signal, run }) {
  const cfg = settings.numbering;
  const log = path.join(gateDir(ctx), `${subject.id}-${mainSha.slice(0, 12)}-${run}-numbering.log`);
  const started = Date.now();
  let ran = await runLogged(cfg.argv, dir, log, { timeoutMs: cfg.timeout_seconds * 1000, signal, env: gateEnv(ctx) });
  if (ran.timedOut) throw new FactoryError(`pre-merge: the migration-numbering check on ${subject.label} timed out after ${cfg.timeout_seconds} s (${log})`);
  if (ran.aborted) throw new FactoryError(`pre-merge: the run for ${subject.label} was stopped (${log})`);
  assertNotKilled(ran, `the migration-numbering check on ${subject.label}`, log);

  const names = async (ref) => (await git(dir, ['ls-tree', '--name-only', ref, `${cfg.dir}/`])).stdout.split('\n').map((l) => path.basename(l.trim())).filter((n) => n.endsWith('.sql'));
  const added = async () => (await git(dir, ['diff', '--name-only', '--diff-filter=A', mainSha, 'HEAD', '--', `${cfg.dir}/`])).stdout
    .split('\n').map((l) => path.basename(l.trim())).filter((n) => n.endsWith('.sql'));
  let plan = [];
  let renumbered = null;
  if (ran.code !== 0) {
    plan = planRenumber(await names(mainSha), await added());
    if (plan.length && await applyMigrationRenumber(dir, plan, cfg.dir, mainSha)) {
      const commit = await git(dir, ['commit', '-m', `chore: migrations: auto-renumber ${plan.map((r) => `${r.from} -> ${r.to}`).join(', ')} (pre-merge gate, T-1067)`]);
      if (commit.code === 0) {
        // A fresh log file: `runLogged` truncates `log`, which would erase the first (failing) run's
        // own output that the blocked note below may still need to quote.
        const retryLog = log.replace(/\.log$/, '-retry.log');
        ran = await runLogged(cfg.argv, dir, retryLog, { timeoutMs: cfg.timeout_seconds * 1000, signal, env: gateEnv(ctx) });
        if (ran.timedOut) throw new FactoryError(`pre-merge: the migration-numbering check on ${subject.label} timed out after ${cfg.timeout_seconds} s (${retryLog})`);
        if (ran.aborted) throw new FactoryError(`pre-merge: the run for ${subject.label} was stopped (${retryLog})`);
        assertNotKilled(ran, `the migration-numbering check on ${subject.label}`, retryLog);
        fs.appendFileSync(log, `\n# migration-numbering check failed; auto-renumbered ${plan.map((r) => `${r.from} -> ${r.to}`).join(', ')} and retried (${retryLog}, exit ${ran.code})\n`);
        if (ran.code === 0) renumbered = plan;
      }
    }
  }
  const seconds = ((Date.now() - started) / 1000).toFixed(1);
  if (ran.code === 0) {
    fs.appendFileSync(log, `\n# migration-numbering check passed in ${seconds} s${renumbered ? ' (after auto-renumber)' : ''}\n`);
    return { seconds: Number(seconds), renumbered };
  }

  // Either the fix did not apply (a `git mv` failed, no commit) or the retry is still red: recompute
  // the plan against whatever `dir` looks like now so the blocked note always names the real gap.
  const finalPlan = renumbered ? plan : planRenumber(await names(mainSha), await added());
  const findings = finalPlan.map((r) => `renumber ${cfg.dir}/${r.from} to ${r.to}`);
  const branch = subject.branches;
  const main = ctx.config.dispatcher.main_branch;
  // No clashing file of the branch: either main is already broken (a duplicate or gap landed without
  // the gate) or the branch broke it some other way (a deleted or renamed migration). Main alone decides.
  const mainBroken = finalPlan.length ? false : await mainFailsNumbering(ctx, settings, mainSha, { signal, run });
  return {
    refused: true, status: 'blocked', mode: 'migration-numbering', findings, renumber: finalPlan, log, seconds, mainSha, mainBroken,
    summary: finalPlan.length
      ? `${branch} adds migration number(s) that ${main} already uses (or that now leave a gap): ${finalPlan.map((r) => `${r.from} → ${r.to}`).join(', ')} (auto-renumber attempted and still red; read the log)`
      : mainBroken
        ? `${main} itself fails the migration-numbering check (a duplicate or a gap already on ${main}); ${branch} adds no clashing file, so the fix belongs on ${main}`
        : `the migration-numbering check passes on ${main} alone but fails on the merge of ${branch}, which adds no clashing file; the branch breaks the numbering (a deleted or renamed migration?); read the log`,
  };
}

export { parseMakeDatabase };

// A recipe that only prints ("make ci: passed") checks nothing, so it is not a job that has to run.
const ECHO_ONLY = /^@?echo\s[^;&|<>`$]*$/;

/**
 * The jobs `make -k` cannot have run when `failed` targets failed: everything `goals` runs that depends on one of them,
 * directly or not, and has a recipe that does something. A dependent outside `goals` never was part of the run, and some
 * (`gen-api`) rewrite the files a check reads.
 * @param {Map<string, {deps: string[], recipe: string[]}>} db
 * @param {string[]} failed
 * @param {string[]} goals the targets the run was asked for
 * @returns {string[]} sorted, without the failed targets themselves
 */
export function skippedJobs(db, failed, goals) {
  const wanted = new Set(goals);
  for (const target of wanted) for (const d of db.get(target)?.deps ?? []) wanted.add(d);
  const blocked = new Set(failed);
  for (let grew = true; grew;) {
    grew = false;
    for (const [target, { deps }] of db) {
      if (!blocked.has(target) && deps.some((d) => blocked.has(d))) { blocked.add(target); grew = true; }
    }
  }
  return [...blocked].filter((t) => wanted.has(t) && !failed.includes(t) && db.get(t)?.recipe.some((l) => !ECHO_ONLY.test(l.trim()))).sort();
}

// make's own report of a failed target. Not anchored: with -O it can follow output that had no final newline.
const MAKE_FAILURE = /make(?:\[\d+\])?: \*\*\* \[(?:[^\]\n]*: )?([^\]\s:]+)\] /g;
const NO_RULE = /make(?:\[\d+\])?: \*\*\* No rule to make target/;
const failedByMake = (text) => [...new Set([...text.replace(ANSI, '').matchAll(MAKE_FAILURE)].map((m) => m[1]))];

// ---- jobs a signal ended --------------------------------------------------------------------------

// The same report with the make level and what became of the target. Nothing may follow the reason on the line.
const MAKE_END = /make(?:\[(\d+)\])?: \*\*\* \[(?:[^\]\n]*: )?([^\]\s:]+)\] (.*)$/;
const BY_SIGNAL = /^(?:Terminated|Killed|Interrupt|Hangup|Error (?:137|143))(?: \(core dumped\))?\s*$/;
// Exit codes of a command a signal ended: -1 is how `runLogged` reports a child that did not exit by itself.
const SIGNAL_EXITS = new Set([-1, 137, 143]);

/** make's reports of failed targets, in order. An indented line is output a job quotes (tools/ci/proof.sh), not a report. */
function makeFailures(text) {
  const out = [];
  for (const raw of text.split('\n')) {
    const line = raw.replace(ANSI, '').replace(/\r$/, '');
    if (/^\s/.test(line)) continue;
    const m = MAKE_END.exec(line);
    if (m) out.push({ level: Number(m[1] ?? 0), target: m[2], signalled: BY_SIGNAL.test(m[3]) });
  }
  return out;
}

const topLevel = (failures) => Math.min(...failures.map((f) => f.level));

/** The targets the outermost make in the log reports as failed. */
function topFailedJobs(text) {
  const all = makeFailures(text);
  const top = topLevel(all);
  return [...new Set(all.filter((f) => f.level === top).map((f) => f.target))];
}

/**
 * Of the failed targets to run again, those no other one runs itself. A target only a nested make reported ran inside a
 * job of the outer make: naming both runs it twice side by side, and two lab boots of one tree remove each other's
 * containers (2026-12-04: `fitness-p3` beside `fitness-profiles`, exit 137 in every re-run, so no train ever got a verdict).
 * @param {string} text the first run's log
 * @param {string[]} targets
 */
export function withoutNestedJobs(text, targets) {
  const all = makeFailures(text);
  const top = topLevel(all);
  const outer = new Set(topFailedJobs(text));
  const inner = new Set(all.filter((f) => f.level !== top && !outer.has(f.target)).map((f) => f.target));
  return outer.size ? targets.filter((t) => !inner.has(t)) : targets;
}

/**
 * The jobs in a make log that a signal ended: their output stops wherever they were, so they count as not run. A job a
 * nested make reports marks the job of the outermost make that ran it (with `-O` its report comes after the nested one).
 * @param {string} text
 * @returns {string[]} sorted target names
 */
export function killedJobs(text) {
  const all = makeFailures(text);
  const top = topLevel(all);
  const out = new Set();
  let nested = []; // killed jobs of nested makes that no outer report has covered yet
  for (const f of all) {
    if (f.level !== top) { if (f.signalled) nested.push(f.target); continue; }
    if (f.signalled || nested.length) out.add(f.target);
    nested = [];
  }
  for (const t of nested) out.add(t);
  return [...out].sort();
}

/**
 * The error for a run that a signal kept from finishing. Like a timeout it is no verdict: nothing merges, nothing is
 * refused, nothing is saved. The text up to ". Logs: " is the error class of the no-verdict streak (gatestreak.mjs).
 */
function killedError(detail, log) {
  return new FactoryError(`pre-merge: a command or job was killed by a signal and did not finish, so there is no verdict. Logs: ${log}. ${detail}`);
}

/** Throw when the command as a whole was ended by a signal. */
export function assertNotKilled(ran, what, log) {
  if (SIGNAL_EXITS.has(ran.code)) throw killedError(`${what} ended with exit ${ran.code}`, log);
}

/**
 * Why a red `make` log does not show a run that ended as `make -k` ends, or null. Exit 2 is make's own end; a killed
 * make has another code. The "not remade" line appears only when a goal waited for a failed job, so a run whose goals
 * are the jobs themselves (`jobsAreGoals`) has none.
 */
function unfinishedRun(text, code, { jobsAreGoals = false } = {}) {
  if (NO_RULE.test(text)) return 'make found no rule for a target, so jobs that need it never ran';
  if (code !== 2 || (!jobsAreGoals && !/make: Target [`'][^'\n]+' not remade because of errors\./.test(text))) return `make did not finish its run (exit ${code}); it must run with -k and reach its end`;
  return null;
}

/**
 * A red `make` run may pass only when every job in it ran. It must have ended as `make -k` ends (exit 2 and its "not
 * remade" line, so make was not killed and did not stop at the first error), with every prerequisite found. `make -k`
 * skips every job that waits for a failed one: those are run once now, alone, in the same tree with the same flags, and
 * judged like the first run (what main already has is excused, anything else refuses). Anything unclear is no verdict.
 * `findings` of a complete result: what the skipped jobs showed that main already has (part of this tree's result).
 * @returns {Promise<{why: string}|{blocked: {lines: string[], log: string, retry: object|null}}|{findings: Map<string, number>, ran: {argv: string[], log: string, jobs: string[]}|null, unsaveable: boolean, retry: object|null}>}
 */
async function completeRun(ctx, settings, dir, identity, code, log, { signal, base, members, main, mainSha, mainTree }) {
  const complete = { findings: new Map(), ran: null, unsaveable: false, retry: null };
  const text = readLog(log).replace(ANSI, '');
  // A partial gate names the jobs themselves as goals, so make has no goal to report as "not remade".
  const why = unfinishedRun(text, code, { jobsAreGoals: Boolean(settings.partial) });
  if (why) return { why };
  const failed = failedByMake(text);
  // Exit 2 with no failed target to read (another locale, an unusual format) shows nothing about what was skipped.
  if (!failed.length) return { why: 'make failed (exit 2) but no failed job could be read from its log, so jobs it held back may never have run' };
  const db = await readMakeDatabase(ctx, dir, log, { signal });
  const goals = settings.argv.slice(1).filter((a) => !a.startsWith('-') && !a.includes('='));
  // With no named goal, or one make does not know, what the run covers is unknown. A failed target make does not know
  // (a nested make's) has no dependents here.
  if (!db || !goals.length || !goals.every((g) => db.has(g))) return { why: "make's database cannot be read to tell which jobs never ran" };
  const jobs = skippedJobs(db, failed, goals);
  if (!jobs.length) return complete;
  const flags = settings.argv.slice(1).filter((a) => a.startsWith('-') || a.includes('='));
  const argv = ['make', ...(flags.includes('-k') ? flags : ['-k', ...flags]), ...jobs];
  const log2 = log.replace(/\.log$/, '-skipped.log');
  const ran = await runLogged(argv, dir, log2, { timeoutMs: settings.timeout_minutes * 60_000, signal, env: gateEnv(ctx), timing: true, stallMs: stallMs(settings), onHalfWindow: halfWindowNote(ctx, `the run of the jobs behind ${failed.join(', ')}`) });
  if (ran.aborted) throw new FactoryError(`pre-merge: the run of the jobs behind ${failed.join(', ')} was stopped (${log2})`);
  if (ran.stalled) throw stalledError(ctx, `the run of the jobs behind ${failed.join(', ')}`, ran, log2);
  if (ran.timedOut) return { why: `${failed.join(', ')} failed and the run of the ${jobs.length} job(s) behind it (${jobs.join(', ')}) timed out` };
  assertTreeIntact(dir, identity, log2);
  const done = { ...complete, ran: { argv, log: log2, jobs } };
  if (ran.code === 0) return done;
  const text2 = readLog(log2).replace(ANSI, '');
  const why2 = unfinishedRun(text2, ran.code, { jobsAreGoals: true });
  if (why2) return { why: `${failed.join(', ')} failed, and running the ${jobs.length} job(s) behind it: ${why2}` };
  const failed2 = failedByMake(text2);
  const still = skippedJobs(db, failed2, jobs);
  if (!failed2.length || still.length) return { why: `${failed.join(', ')} failed, and ${failed2.length ? `${failed2.join(', ')} failed again, so ${still.join(', ')} may never have run` : 'the run of the jobs behind it failed with no failed job named'}` };
  const { kept } = excuseRefFindings(extractFindings(readLog(log2), [fs.realpathSync(dir), dir]), members.map(branchName));
  const against = () => (base.code === 0 ? new Map() : base.findings);
  let fresh = newFindings(against(), kept);
  let retry = null;
  let seen = kept;
  if (killedJobs(text2).length || (fresh.length && settings.retry_failed_jobs)) {
    retry = await retryFailedJobs(ctx, settings, dir, kept, log2, members, { signal });
    if (retry) { seen = retry.confirmed; fresh = newFindings(against(), seen); }
  }
  fresh = await checkBaselineOnMain(ctx, settings, { mainSha, mainTree, base, seen, fresh, signal });
  const info = retry ? { argv: retry.argv, log: retry.log, dropped: retry.dropped } : null;
  if (fresh.length) return { blocked: { lines: findingLines(fresh, main), log: log2, retry: info } };
  // A re-run that saw nothing readable or stopped early shows these findings in one run only, so no result is saved.
  return { ...done, findings: seen, retry: info, unsaveable: Boolean(retry && (retry.seenOnce || (!retry.confirmed.size && retry.failed))) };
}

function findingLines(fresh, main) {
  return fresh.map((f) => (f.known ? `${f.key}  (${f.extra} more than the ${f.known} on ${main})` : f.extra > 1 ? `${f.key}  (${f.extra} times)` : f.key));
}

// The two runs ran different jobs, so what they saw adds up.
const mergeFindings = (a, b) => { const out = new Map(a); for (const [k, c] of b) out.set(k, (out.get(k) ?? 0) + c); return out; };

/**
 * The part of a make log that ends in `target`'s failure and starts after the failure before it. With -O a job's output
 * is one block ahead of its error line, so another failed job's lines are not in it.
 */
export function outputOfFailedTarget(text, target) {
  const lines = text.replace(ANSI, '').split('\n');
  let from = 0;
  for (let i = 0; i < lines.length; i++) {
    const hit = [...lines[i].matchAll(MAKE_FAILURE)].map((m) => m[1]);
    if (hit.includes(target)) return lines.slice(from, i).join('\n');
    if (hit.length) from = i + 1;
  }
  return '';
}


/** `parseMakeDatabase` for the Makefiles in `dir`, or null when make's database cannot be read. Runs no recipe: `:` is no target. */
async function readMakeDatabase(ctx, dir, log, { signal } = {}) {
  const dbLog = log.replace(/\.log$/, '-makedb.log');
  const ran = await runLogged(['make', '-pRrq', ':'], dir, dbLog, { timeoutMs: 120_000, signal, env: { ...gateEnv(ctx), LC_ALL: 'C' } });
  if (ran.aborted) throw new FactoryError(`pre-merge: reading make's database was stopped (${dbLog})`);
  if (ran.timedOut) return null;
  const printed = fs.readFileSync(dbLog, 'utf8');
  if (!printed.includes('\n# files hash-table stats')) return null; // cut off: missing entries would hide dependencies
  return parseMakeDatabase(printed);
}

/**
 * Merge plan 5.1: run the jobs that failed once more in the candidate tree and keep only the findings that appear in
 * both runs. `make`: just the failed targets (`FAILED <target>` keys, same flags); any other command: the whole command.
 * Returns null when it cannot be scoped or the re-run could not finish (the first run's findings then stand).
 *
 * A job a signal ended in the first run (`killedJobs`) counts as not run: it is run again on its own and everything
 * that run shows counts, whatever the first run printed. The first run's findings cannot stand then, so wherever null
 * would be returned this throws (no verdict). A re-run in which a job is killed throws too, whatever the first run did.
 * `failed`: a re-run command exited non-zero. `seenOnce`: `confirmed` is the re-run alone, not what both runs showed.
 * @returns {Promise<{argv: string[], log: string, confirmed: Map<string, number>, dropped: string[], failed: boolean, killed: string[]}|null>}
 */
async function retryFailedJobs(ctx, settings, dir, head, log, members, { signal } = {}) {
  let argv = settings.argv;
  const isMake = settings.argv[0] === 'make';
  const killed = killedJobs(readLog(log));
  const failedTargets = [...new Set([...head.keys()].map((k) => /^FAILED (\S+)$/.exec(k)?.[1]).filter(Boolean))];
  /** @type {{argv: string[], log: string, scopedGo?: boolean, alone?: boolean}[]} */
  const runs = [];
  const log2 = log.replace(/\.log$/, '-retry.log');
  const flags = makeFlags(settings.argv);
  if (isMake) {
    let targets = withoutNestedJobs(readLog(log), failedTargets.filter((t) => !killed.includes(t)));
    if (!targets.length && !killed.length) return null;
    // The killed jobs first and on their own, so all of that run's output is theirs: if they die again, stop at once.
    if (killed.length) runs.push({ argv: ['make', ...flags, ...killed], log: log.replace(/\.log$/, '-retry-killed.log'), alone: true });
    // `test-go` is about 50 minutes: re-run only the Go tests that failed, in their own packages (a few minutes at most).
    const scoped = targets.includes(GO_TEST_TARGET) ? scopedGoRetry(readLog(log), targets) : null;
    if (scoped) {
      targets = targets.filter((t) => t !== GO_TEST_TARGET);
      runs.push({ argv: scoped, log: targets.length ? log2.replace(/\.log$/, '-go.log') : log2, scopedGo: true });
    }
    if (targets.length) runs.push({ argv: ['make', ...flags, ...targets], log: log2 });
    argv = runs.flatMap((r, i) => (i ? ['&&', ...r.argv] : r.argv));
  } else {
    runs.push({ argv, log: log2, alone: killed.length > 0 });
  }
  const head2 = new Map(); // what the re-runs of jobs that had finished show
  const alone = new Map(); // what the runs of the killed jobs show: all of it counts
  const asked = isMake ? new Set([...failedTargets, ...killed]) : null;
  let failed = false;
  // A re-run that clears nothing: the first run's findings stand, unless it holds a job that never finished.
  const unusable = (why, runLog) => { if (killed.length) throw killedError(`${killed.join(', ')} was killed in the first run and ${why}`, runLog); return null; };
  for (const r of runs) {
    const ran = await runLogged(r.argv, dir, r.log, { timeoutMs: settings.timeout_minutes * 60_000, signal, env: gateEnv(ctx), timing: false, stallMs: stallMs(settings), onHalfWindow: halfWindowNote(ctx, 'the re-run of the failed jobs') });
    if (ran.aborted) throw new FactoryError(`pre-merge: the re-run of the failed jobs was stopped (${r.log})`);
    if (ran.stalled) throw stalledError(ctx, 'the re-run of the failed jobs', ran, r.log);
    if (ran.timedOut) return unusable('its re-run timed out', r.log);
    assertNotKilled(ran, 'the re-run of the failed jobs', r.log);
    const text = readLog(r.log);
    const again = killedJobs(text);
    if (again.length) throw killedError(`${again.join(', ')} was killed in the re-run`, r.log);
    // A re-run that did not check everything cannot clear a finding it may never have reached.
    if (notChecked(text).length) return unusable('its re-run did not check everything', r.log);
    if (ran.code !== 0) failed = true;
    if (asked && !r.scopedGo && ran.code !== 0) {
      // A job that failed only now (a prerequisite, say) kept the asked-for jobs from running; an unreadable re-run
      // shows nothing. For a killed job only the outer make's jobs are held to that: what a nested make inside it
      // reports may well be new, since the first run never got that far.
      const now = r.alone ? topFailedJobs(text) : failedByMake(text);
      const wanted = r.alone ? new Set(killed) : asked;
      if (ran.code !== 2 || !now.length || now.some((t) => !wanted.has(t)) || NO_RULE.test(text)) return unusable('its re-run did not show that it ran to its end', r.log);
    }
    const { kept } = excuseRefFindings(extractFindings(text, [fs.realpathSync(dir), dir]), members.map(branchName));
    if (r.alone && !isMake && ran.code !== 0 && !kept.size) return unusable('its re-run failed with nothing readable', r.log);
    const into = r.alone ? alone : head2;
    for (const [k, c] of kept) into.set(k, (into.get(k) ?? 0) + c);
    // A direct `go test` prints no `make: *** [... test-go]` line, so a red re-run stands in for it.
    if (r.scopedGo && ran.code !== 0) into.set(`FAILED ${GO_TEST_TARGET}`, Math.max(1, into.get(`FAILED ${GO_TEST_TARGET}`) ?? 0));
  }
  const last = runs[runs.length - 1].log;
  // A first run that stopped early (merge plan 5.11) did not run every check, so "seen in both runs" cannot be asked of it:
  // when the re-run got further (no early stop), it is the first complete run, and all its findings count.
  // The same for a first run that a phase limit cut short (`light-incomplete`); a re-run that was cut short never gets here.
  const early = (m) => [...m.keys()].some((k) => k.startsWith(EARLY_STOP));
  const seenOnce = (early(head) && !early(head2)) || notChecked(readLog(log)).length > 0;
  if (seenOnce && failed && !head2.size && !alone.size) return unusable('a red re-run shows nothing readable', last);
  let confirmed = new Map();
  if (seenOnce) confirmed = new Map(head2);
  else {
    for (const [key, count] of head) {
      const both = Math.min(count, head2.get(key) ?? 0);
      if (both > 0) confirmed.set(key, both);
    }
  }
  confirmed = mergeFindings(confirmed, alone);
  const dropped = [...head.keys()].filter((k) => (seenOnce ? !confirmed.has(k) : (confirmed.get(k) ?? 0) < head.get(k)));
  return { argv, log: last, confirmed, dropped, failed, killed, ...(seenOnce ? { seenOnce: true } : {}) };
}

/**
 * The narrowed Go re-run, or null to re-run all of `test-go`. Every package the log shows as failed must be in
 * `test-go`'s own output or in another failed job's (that job is re-run itself); one left over may be `test-go`'s,
 * cut off by text that looks like a make error.
 */
function scopedGoRetry(text, targets) {
  const own = outputOfFailedTarget(text, GO_TEST_TARGET);
  // Another job covers a package only if make itself reported that job's failure (`[Makefile:12: job]`): a line that
  // only looks like make's, printed by a test, must not take a package out of the re-run.
  const reported = (t) => text.replace(ANSI, '').split('\n').some((l) => [...l.matchAll(MAKE_FAILURE)].some((m) => m[1] === t && /\[[^\]\s]+:\d+: /.test(m[0])));
  const covered = new Set([own, ...targets.filter((t) => t !== GO_TEST_TARGET && reported(t)).map((t) => outputOfFailedTarget(text, t))]
    .flatMap((part) => [...failedGoTests(part).keys()]));
  return [...failedGoTests(text).keys()].every((pkg) => covered.has(pkg)) ? goTestRetryArgv(own) : null;
}

const GO_TEST_TARGET = 'test-go';
const EARLY_STOP = 'light-filter/early-stop: ';
const GO_PKG = /^[\w./@~-]+$/;
const GO_TEST_NAME = /^Test[\w]*$/;

/**
 * The Go packages that failed in a `go test ./...` log and, per package, the top-level tests that failed
 * (a package with no named failing test, such as a build failure, panic or timeout, maps to an empty set).
 * go test prints one package's output together, ending in `FAIL\t<pkg>\t<time>`, so the `--- FAIL:` lines
 * seen since the last package result belong to the next package line.
 * @param {string} text
 * @returns {Map<string, Set<string>>}
 */
export function failedGoTests(text) {
  const out = new Map();
  let tests = new Set();
  for (const raw of text.split('\n')) {
    const line = raw.replace(ANSI, '').replace(/\r$/, '');
    const t = /^\s*--- FAIL: (\S+)/.exec(line);
    if (t) { tests.add(t[1].split('/')[0]); continue; }
    const pkg = /^(ok|FAIL|\?)\s+(\S+)/.exec(line);
    if (!pkg) continue;
    if (pkg[1] === 'FAIL' && GO_PKG.test(pkg[2])) {
      // A package run in parts (merge plan 5.13) has several result lines: add them up, and one part that failed
      // without naming a test (a crash, a timeout) means the whole package has to run again.
      const before = out.get(pkg[2]);
      out.set(pkg[2], !before ? tests : before.size && tests.size ? new Set([...before, ...tests]) : new Set());
    }
    tests = new Set();
  }
  return out;
}

/**
 * The command that re-runs just the failed Go tests, or null when the log names no failed package or a name
 * is not a plain Go identifier or import path (the whole target is then re-run, as before). Test names come
 * from a log, so they only reach the command line as separate, validated arguments, never through a shell.
 * A package with no named failing test is re-run whole.
 * @param {string} text
 * @returns {string[]|null}
 */
export function goTestRetryArgv(text) {
  const failed = failedGoTests(text);
  if (!failed.size) return null;
  const names = new Set();
  let whole = false;
  for (const tests of failed.values()) {
    if (!tests.size) whole = true;
    for (const n of tests) { if (!GO_TEST_NAME.test(n)) return null; names.add(n); }
  }
  const run = whole || !names.size ? [] : ['-run', `^(${[...names].sort().join('|')})$`];
  return ['go', 'test', '-count=1', '-p', '3', '-timeout', '45m', ...run, ...[...failed.keys()].sort()];
}

const mainNumbering = new Map(); // main commit → whether the numbering check fails on main alone

/**
 * Run the numbering check on `main` alone, once per main commit. A check that cannot finish throws,
 * so the gate retries later instead of blaming anyone.
 */
async function mainFailsNumbering(ctx, settings, mainSha, { signal, run }) {
  if (mainNumbering.has(mainSha)) return mainNumbering.get(mainSha);
  const cfg = settings.numbering;
  const dir = path.join(scratchRoot(ctx), `main-numbering-${mainSha.slice(0, 12)}-${run}`);
  const log = path.join(gateDir(ctx), `main-${mainSha.slice(0, 12)}-${run}-numbering.log`);
  await addDetached(ctx, dir, mainSha);
  try {
    const ran = await runLogged(cfg.argv, dir, log, { timeoutMs: cfg.timeout_seconds * 1000, signal });
    if (ran.timedOut || ran.aborted) throw new FactoryError(`pre-merge: the migration-numbering check on ${mainSha.slice(0, 12)} alone did not finish (${log})`);
    assertNotKilled(ran, `the migration-numbering check on ${mainSha.slice(0, 12)} alone`, log);
    if (mainNumbering.size > 64) mainNumbering.clear();
    mainNumbering.set(mainSha, ran.code !== 0);
    return ran.code !== 0;
  } finally {
    await dropWorktree(ctx, dir);
  }
}

/** A slow disk can hold a merge for minutes; git's usual 60 s limit would fail a good one. */
const TRIAL_MERGE_TIMEOUT_MS = 5 * 60_000;

/**
 * Run the gate for a finished ticket. A train of one (see `runPreMergeTrain`).
 *
 * Statuses: `pass` (merge may proceed), `blocked` (the branch adds a finding or breaks a green
 * job; `findings` names them), `conflict` (main moved and the branch no longer merges cleanly).
 * Anything that stops the gate from judging (a timeout, a worktree failure, a stop request)
 * throws, so the merge is never allowed by accident.
 *
 * @param {object} ctx
 * @param {{id: string, title: string}} ticket
 * @param {{signal?: AbortSignal, argv?: string[]}} [opts] `argv` overrides the configured command (dry runs)
 * @returns {Promise<{status: 'pass'|'blocked'|'conflict', mode?: string, findings: string[], summary: string, log?: string, baseLog?: string}>}
 */
export async function runPreMergeGate(ctx, ticket, opts = {}) {
  return runPreMergeTrain(ctx, [ticket], opts);
}

/**
 * Run the gate once on several finished tickets together (the merge train, T-1297). The tickets are
 * merged one after another, in the order given, onto `main` in a scratch worktree, and the numbering
 * check and the configured command run once on the combined result.
 *
 * A ticket that does not merge cleanly is left out and reported in `conflicts`: one that conflicts
 * while nothing else has been merged yet conflicts with `main` itself (`withMain`, the caller reopens
 * it as before); a later one conflicts with an earlier train member (the caller leaves it done for the
 * next train). The verdict is for the tickets in `members` only. `blocked` does not say which member
 * is at fault: the caller splits the train (`splitTrain`) and gates the halves.
 *
 * Statuses and throwing are as for `runPreMergeGate`; `conflict` means no member merged at all. A
 * A `pass` carries `mainSha`, the `main` commit this verdict was judged against: with more than one
 * gate lane running at once (T-2210) a sibling lane can land first, so the caller must check `main`
 * is still at `mainSha` before trusting the verdict enough to really merge. It also carries
 * `renumber` (T-1067) when the numbering check only passed after this run auto-renumbered a
 * colliding migration in its own scratch worktree: the caller must re-apply that same plan
 * (`applyMigrationRenumber`) to the real merge, which redoes the merge from scratch and would
 * otherwise reproduce the exact collision this run just fixed.
 *
 * @param {object} ctx
 * @param {{id: string, title: string}[]} tickets in merge order
 * @param {{signal?: AbortSignal, argv?: string[], mainSha?: string}} [opts] `mainSha`: the commit of `main` to judge against,
 *   read by a caller that knows no landing is in progress (default: `main` as it is now)
 * @returns {Promise<{status: 'pass'|'blocked'|'conflict', mode?: string, findings: string[], summary: string, log?: string, baseLog?: string,
 *   members: string[], conflicts: {id: string, detail: string, withMain: boolean}[], mainSha?: string, renumber?: {from: string, to: string}[]}>}
 */
export async function runPreMergeTrain(ctx, tickets, { signal, argv, mainSha: pinned, timeoutMinutes } = {}) {
  if (!tickets.length) throw new FactoryError('pre-merge: a train needs at least one ticket');
  let settings = preMergeSettings(ctx.config);
  if (argv) settings.argv = argv;
  if (timeoutMinutes) settings.timeout_minutes = timeoutMinutes;
  const main = ctx.config.dispatcher.main_branch;
  const mainSha = pinned || (await git(ctx.root, ['rev-parse', '--verify', '-q', `refs/heads/${main}`])).stdout.trim();
  if (!mainSha) throw new FactoryError(`pre-merge: branch "${main}" not found`);
  for (const ticket of tickets) {
    if ((await git(ctx.root, ['rev-parse', '--verify', '-q', `refs/heads/${branchName(ticket.id)}`])).code !== 0) {
      throw new FactoryError(`pre-merge: branch "${branchName(ticket.id)}" not found`);
    }
  }
  const ids = tickets.map((t) => t.id);
  const name = ids.length === 1 ? ids[0] : `train-${ids.join('+')}`;
  const label = ids.length === 1 ? ids[0] : `the train ${ids.join(', ')}`;
  const mainTree = await treeOf(ctx, mainSha);
  const run = runTag();
  const dir = path.join(scratchRoot(ctx), `cand-${name}-${run}`);
  const log = path.join(gateDir(ctx), `${name}-${mainSha.slice(0, 12)}-${run}.log`);
  const identity = await addDetached(ctx, dir, mainSha);
  try {
    const members = [];
    const conflicts = [];
    for (const ticket of tickets) {
      const merged = await git(dir, ['merge', '--no-ff', '--no-edit', '-m', `Merge ${ticket.id}: ${ticket.title}`, branchName(ticket.id)], { timeoutMs: TRIAL_MERGE_TIMEOUT_MS });
      if (merged.code === 0) { members.push(ticket.id); continue; }
      // Only what git itself calls a conflict is one. A merge that timed out or failed for another reason says nothing
      // about the ticket, and may have left the tree half merged (or merged): no verdict, and the tree is thrown away.
      if (!/^CONFLICT/m.test(merged.stdout)) {
        const why = (merged.stderr || merged.stdout).trim().split('\n').slice(0, 3).join(' | ');
        throw Object.assign(new FactoryError(`pre-merge: the trial merge of ${ticket.id} failed without a conflict (exit ${merged.code}: ${why}), so there is no verdict`), { ticketIds: [ticket.id] });
      }
      const detail = (merged.stdout + merged.stderr).trim().split('\n').slice(0, 6).join(' | ');
      await git(dir, ['merge', '--abort']);
      conflicts.push({ id: ticket.id, detail, withMain: members.length === 0 });
    }
    const outcome = { members, conflicts };
    if (!members.length) return { status: 'conflict', findings: [], summary: conflicts[0].detail, ...outcome };

    const subject = { id: name, label, branches: members.map(branchName).join(', ') };
    let numberingSeconds = null;
    let renumber = null;
    if (settings.numbering) {
      const checked = await checkMigrationNumbering(ctx, settings, dir, mainSha, subject, { signal, run });
      if (checked.refused) { const { refused, ...verdict } = checked; return { ...verdict, ...outcome }; }
      numberingSeconds = checked.seconds;
      renumber = checked.renumbered;
    }
    // Only this dry run's own worktree is auto-fixed above: the real merge (`mergeTicket`) redoes the
    // merge from scratch on the real branches, so it reproduces the same collision unless the caller
    // applies this identical, already-validated plan to the real checkout too (T-1067). `mainSha` is
    // the base this verdict was judged against: with more than one gate lane in flight at once
    // (T-2210) the caller must check `main` hasn't moved under it before trusting a `pass` enough to
    // really merge.
    const withRenumber = (verdict) => ({ ...verdict, mainSha, ...(renumber ? { renumber } : {}) });
    const withTiming = (text) => (numberingSeconds === null ? text : `${text}; migration numbering checked in ${numberingSeconds} s`);
    const said = () => (settings.gateNote ? ` [${settings.gateNote}]` : ''); // which gate judged: the affected jobs, or all of them and why
    // Only the gate proper is cut down: a caller that names its own command (pre-screen, train check) gets it whole.
    if (settings.affected_only && !argv) settings = await affectedSettings(ctx, settings, dir, mainSha);
    if (settings.gateNote) fs.mkdirSync(path.dirname(log), { recursive: true }), fs.writeFileSync(`${log}.plan.json`, JSON.stringify({ note: settings.gateNote, argv: settings.argv, plan: settings.partial?.plan ?? null }));
    if (settings.partial) outcome.affected = { jobs: settings.partial.plan.jobs, minutes: Math.round(settings.partial.plan.minutes.total) };
    const startedAt = new Date();
    const ran = await runLogged(settings.argv, dir, log, { timeoutMs: settings.timeout_minutes * 60_000, signal, env: gateEnv(ctx), timing: true, stallMs: stallMs(settings), onHalfWindow: halfWindowNote(ctx, `${shownArgv(settings.argv)} on ${label}`) });
    if (ran.stalled) throw stalledError(ctx, `${shownArgv(settings.argv)} on ${label}`, ran, log);
    if (ran.timedOut) throw new FactoryError(`pre-merge: ${shownArgv(settings.argv)} on ${label} timed out after ${settings.timeout_minutes} minutes (${log})`);
    if (ran.aborted) throw new FactoryError(`pre-merge: the run for ${label} was stopped (${log})`);
    assertTreeIntact(dir, identity, log);
    assertNotKilled(ran, `${shownArgv(settings.argv)} on ${label}`, log);
    const headTree = (await git(dir, ['rev-parse', '--verify', '-q', 'HEAD^{tree}'])).stdout.trim() || null;
    // A run that did not check everything can refuse for what it did see, and can never pass.
    const missing = notChecked(readLog(log));
    const partial = () => ({
      status: 'partial', findings: [], notChecked: missing, log, ...outcome,
      summary: `${shownArgv(settings.argv)} on ${label} found nothing new in what finished, but not checked: ${missing.join('; ')}`,
    });
    if (ran.code === 0 && missing.length) return partial();
    if (ran.code === 0) {
      await recordBaseline(ctx, settings, headTree, { code: 0, findings: new Map(), log }, name, startedAt);
      return withRenumber({ status: 'pass', mode: 'green', findings: [], summary: withTiming(`${shownArgv(settings.argv)} passed on the merge result${said()}`), log, ...outcome });
    }

    const { kept: head, excused, ownKeys } = excuseRefFindings(extractFindings(readLog(log), [fs.realpathSync(dir), dir]), members.map(branchName));
    const onlyExcused = excused.length > 0 && !head.size; // red solely because of other sessions' branches
    if (missing.length && !head.size) return partial(); // nothing to compare: main need not run
    let base = settings.partial
      ? await partialBaseline(ctx, settings, dir, mainSha, mainTree, log, { signal })
      : await baseline(ctx, settings, mainSha, mainTree, { signal });
    if (base.narrow && !base.stale) {
      // The narrowed run of main shows what its failed jobs print. A new-looking line from elsewhere needs the whole selection.
      const unmatched = newFindings(base.code === 0 ? new Map() : base.findings, head);
      if (unmatched.length && !fromFailedJobs(unmatched, log, [fs.realpathSync(dir), dir])) base = await baseline(ctx, settings, mainSha, mainTree, { signal });
    }
    assertTreeIntact(dir, identity, log);
    base.findings = new Map(base.findings);
    for (const key of ownKeys) base.findings.delete(key); // the candidate's own branch is its violation, whoever listed it first
    let reuse = `${said()}; baseline: ${base.note}${excused.length ? `; not counted, they come from the repository's refs and not the candidate (P7): branch ${excused.join(', ')}` : ''}`;
    if (base.stale) { // the baseline is an older tree: it can clear the merge result, never convict it
      const fresh = base.code === 0 ? [...head.keys()] : newFindings(base.findings, head).map((f) => f.key);
      if ((!head.size && !onlyExcused) || fresh.length) {
        const named = fresh.slice(0, 10).map((k) => `\n  - ${k}`).join('');
        throw new FactoryError(`pre-merge: ${base.note}; ${head.size || onlyExcused ? `${fresh.length} finding(s) of the merge result are not in it, so the gate cannot tell whether ${main} or the branch adds them${named}${fresh.length > 10 ? '\n  …' : ''}` : 'the merge result has no recognisable finding line'}. Logs: ${log}`);
      }
    }
    let fresh = newFindings(base.code === 0 ? new Map() : base.findings, head);
    let retried = null;
    const killed = killedJobs(readLog(log));
    // About to refuse: does it reproduce? And a killed job has to run again whatever the findings and settings say.
    if (killed.length || (settings.retry_failed_jobs && fresh.length)) {
      retried = await retryFailedJobs(ctx, settings, dir, head, log, members, { signal });
      if (retried) fresh = newFindings(base.code === 0 ? new Map() : base.findings, retried.confirmed);
      if (base.stale && fresh.length) throw new FactoryError(`pre-merge: ${base.note}; the re-run shows ${fresh.length} finding(s) it does not have, so the gate cannot tell whether ${main} or the branch adds them. Logs: ${retried.log}`);
    }
    fresh = await checkBaselineOnMain(ctx, settings, { mainSha, mainTree, base, seen: retried ? retried.confirmed : head, fresh, signal });
    const killedNote = killed.length ? `; ${killed.join(', ')} was killed by a signal in the first run, so its findings come from the re-run alone` : '';
    const retryNote = retried ? (retried.dropped.length ? `; re-ran ${shownArgv(retried.argv)} once: ${retried.dropped.length} finding(s) did not reproduce and are not counted (${retried.dropped.slice(0, 3).join(' | ').slice(0, 220)})${killedNote}` : `; re-ran ${shownArgv(retried.argv)} once: the findings reproduced${killedNote}`) : '';
    reuse += base.checkNote ?? '';
    if (missing.length && !retried?.seenOnce) { // (a complete re-run is the first full result, and is judged as one below)
      if (!fresh.length) return partial();
      reuse += `; not checked: ${missing.join('; ')}`;
      return {
        status: 'blocked', mode: 'new-findings', findings: findingLines(fresh, main), log, baseLog: base.log, ...(retried ? { retry: { argv: retried.argv, log: retried.log, dropped: retried.dropped } } : {}), ...outcome,
        summary: `${shownArgv(settings.argv)} on ${label} shows ${fresh.length} finding(s) ${main} does not have${reuse}${retryNote}`,
      };
    }
    const checkedBefore = base.checkNote ?? '';
    const total = (m) => [...m.values()].reduce((a, b) => a + b, 0);
    const lines = findingLines(fresh, main);
    const flakyCleared = Boolean(retried) && fresh.length === 0; // every new finding failed to reproduce on the re-run
    if (base.code === 0 && !onlyExcused && !flakyCleared) {
      return {
        status: 'blocked', mode: 'main-green', findings: lines, log, baseLog: base.log, ...outcome,
        summary: `${main} is green and ${shownArgv(settings.argv)} fails on the merge result${lines.length ? '' : ' with no recognisable finding line; read the log'}${reuse}${retryNote}`,
      };
    }
    if (!head.size && !onlyExcused) {
      return {
        status: 'blocked', mode: 'unrecognised', findings: [], log, baseLog: base.log, ...outcome,
        summary: `${shownArgv(settings.argv)} fails on the merge result and the log has no recognisable finding line, so it cannot be compared with the red ${main}; read the log${reuse}${retryNote}`,
      };
    }
    if (fresh.length) {
      return {
        status: 'blocked', mode: 'new-findings', findings: lines, log, baseLog: base.log, ...(retried ? { retry: { argv: retried.argv, log: retried.log, dropped: retried.dropped } } : {}), ...outcome,
        summary: `${main} is red (${total(base.findings)} known findings) and the merge result adds ${lines.length} that ${main} does not have${reuse}${retryNote}`,
      };
    }
    // Every way left from here is a pass. A red run may only pass when make ran every job: `make -k` skips whatever waits
    // for a failed one, and re-running that one alone says nothing about the skipped jobs. No ticket is at fault, so
    // this is no verdict: nothing merges and the whole gate runs again later.
    let skipped = { findings: new Map(), ran: null, unsaveable: false, retry: null };
    if (settings.argv[0] === 'make') {
      const done = await completeRun(ctx, settings, dir, identity, ran.code, log, { signal, base, members, main, mainSha, mainTree });
      reuse += (base.checkNote ?? '').slice(checkedBefore.length);
      if (done.why) throw new FactoryError(`pre-merge: ${done.why}; the gate cannot pass the merge result. Logs: ${log}`);
      if (done.blocked) {
        return {
          status: 'blocked', mode: 'new-findings', findings: done.blocked.lines, log: done.blocked.log, baseLog: base.log, ...(done.blocked.retry ? { retry: done.blocked.retry } : {}), ...outcome,
          summary: `${main} is ${base.code === 0 ? 'green' : `red (${total(base.findings)} known findings)`}; the first run failed only for findings ${main} has, and the jobs behind its failed jobs, run once on their own, add ${done.blocked.lines.length} that ${main} does not have${reuse}${retryNote}`,
        };
      }
      skipped = done;
    }
    const skippedNote = skipped.ran ? `; ran the ${skipped.ran.jobs.length} job(s) the failed ones had held back once on their own (${skipped.ran.jobs.join(', ')}): ${skipped.findings.size ? 'only findings main has' : 'passed'}` : '';
    const saveable = !skipped.unsaveable;
    const kept = (m) => mergeFindings(m, skipped.findings);
    if (flakyCleared) {
      // The next main's baseline is only what failed both times: a finding that did not reproduce is left out, so it is
      // never excused later. Each finding kept here is one main already had (no new finding is left), so this baseline
      // excuses nothing more than the one just used. Without it, the next failing run spends a full run on main
      // (2026-11-28/29). A red re-run with nothing readable in it is not saved: it must not pass for a green main. Nor is
      // a result after an early stop: its findings were seen in the re-run only.
      const confirmed = kept(retried.confirmed);
      if (saveable && !retried.seenOnce && (confirmed.size || !retried.failed)) {
        await recordBaseline(ctx, settings, headTree, { code: confirmed.size ? ran.code : 0, findings: confirmed, log }, name, startedAt);
      }
      return withRenumber({
        status: 'pass', mode: 'ratchet', findings: [], log, baseLog: base.log, retry: { argv: retried.argv, log: retried.log, dropped: retried.dropped }, ...outcome,
        summary: withTiming(`${base.code === 0 ? `${main} is green` : `${main} is red (${total(base.findings)} known findings)`}; after re-running the failed jobs once the merge result adds no finding that ${main} does not have${reuse}${retryNote}${skippedNote}`),
      });
    }
    if (saveable) await recordBaseline(ctx, settings, headTree, { code: ran.code, findings: kept(head), log }, name, startedAt);
    return withRenumber({
      status: 'pass', mode: 'ratchet', findings: [], log, baseLog: base.log, ...outcome,
      summary: withTiming(base.code === 0 ? `${main} is green; the merge result is red only for ${excused.length} branch finding(s) that are not the candidate's${reuse}${retryNote}${skippedNote}` : `${main} is red (${total(base.findings)} known findings); the merge result adds none (${total(head)} findings, all already on ${main})${reuse}${retryNote}${skippedNote}`),
    });
  } finally {
    await dropWorktree(ctx, dir);
  }
}

/**
 * Split a refused train in halves (the first half is the larger when the count is odd). Each half
 * keeps the queue order, and the first is gated and merged before the second is gated on the new
 * `main`, so the ticket that adds the findings ends up alone in a train of one.
 * @template T
 * @param {T[]} members
 * @returns {[T[], T[]]}
 */
export function splitTrain(members) {
  const mid = Math.ceil(members.length / 2);
  return [members.slice(0, mid), members.slice(mid)];
}

/**
 * Text for the reopen note: what to fix and where the logs are.
 * @param {Awaited<ReturnType<typeof runPreMergeGate>>} gate
 * @param {string} main
 */
export function blockedNote(gate, main) {
  if (gate.mode === 'migration-numbering') {
    const moves = (gate.renumber ?? []).map((r) => `git mv migrations/${r.from} migrations/${r.to}`);
    return [
      `the pre-merge gate refused the merge: ${gate.summary}.`,
      moves.length ? `Renumber to ${gate.renumber.map((r) => r.to.split('_')[0]).join(', ')}: ${moves.join(' ; ')}. Then fix every reference to the old number (tests, comments, docs, ticket notes) and re-run go test ./migrations/ -run TestMigrationNumbersAreUniqueAndContiguous.` : null,
      `Merge ${main} into the branch first so you see the numbers it uses now; if ${main} moves again before you advance, the gate will name the next free number again.`,
      `Log: ${gate.log}.`,
    ].filter(Boolean).join(' ');
  }
  const shown = gate.findings.slice(0, 25);
  const more = gate.findings.length - shown.length;
  return [
    `the pre-merge gate refused the merge: ${gate.summary}.`,
    shown.length ? `New findings (key = check and message, positions removed):\n${shown.map((l) => `  - ${l}`).join('\n')}${more > 0 ? `\n  … and ${more} more` : ''}` : null,
    `Logs: ${gate.log}${gate.baseLog ? ` · ${main}: ${gate.baseLog}` : ''}.`,
    `Fix the cause in the code (never weaken, skip or edit the check to get green), merge ${main} into the branch, run the failing job locally, and advance again.`,
  ].filter(Boolean).join(' ');
}
