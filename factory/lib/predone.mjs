// The pre-done check (`dispatcher.pre_done`). Before a ticket advances into `done`, the factory
// itself merges its branch with the current main branch in a scratch worktree and runs the cheap,
// deterministic checks that the changed paths can affect. The worker waits in the same call and gets
// the exact failure, so it is fixed while the worker still has the ticket, not at the merge gate.
//
//  - pass: every selected check passed, or shows only what main shows too.
//  - fail: a conflict with main, or a finding main does not have.
//  - incomplete: a time limit, no free slot, or an infrastructure failure. The ticket does not
//    advance, and the run that ends because of it costs no attempt (up to a limit).
//
// Nothing here is a verdict the merge gate relies on: the gate still judges the merge result. The one
// write it makes is `auto_fix`: output of a check's own generator, committed to the ticket branch.
import fs from 'node:fs';
import path from 'node:path';
import { git } from './git.mjs';
import { FactoryError } from './errors.mjs';
import { appendEvent, getEntity, nowIso, readJson, updateEntity, withLock } from './store.mjs';
import { addNote } from './tickets.mjs';
import { nextPosition, WORK_STAGES } from './flows.mjs';
import { branchName, worktreePath } from './worktree.mjs';
import { inScope } from './culprit.mjs';
import {
  addDetached, applyMigrationRenumber, assertTreeIntact, dropWorktree, excuseRefFindings, extractFindings,
  gateEnv, killedJobs, newFindings, planRenumber, preMergeSettings, readLog, runLogged, runTag, WORKER_PG_SLOTS,
} from './premerge.mjs';

export const PRE_DONE_DEFAULTS = Object.freeze({
  enabled: false,
  // Also check the owner's advance out of in_progress, so a failure reaches whoever wrote the code.
  on_leaving_implement: false,
  // All of one call, waiting for a slot included. Below the 10 minutes a worker's shell command may take.
  budget_minutes: 9,
  // How many calls may run checks at the same time, across all workers.
  max_concurrent: 2,
  // How many checks of one call run side by side. Checks with a `fix` run first, one at a time; checks
  // that name the same `lock` never run together.
  parallel: 1,
  // After an unfinished call, the same main commit is used for this long, so finished checks stay finished.
  resume_minutes: 60,
  // How many unfinished calls on one branch commit may end a run without costing an attempt; then the ticket is blocked.
  free_incomplete_runs: 3,
  // Run a check's `fix` command and commit what it regenerates to the ticket branch.
  auto_fix: true,
  env: {},
  // Output that means the check could not judge: matched only in a failed check's log.
  infra_patterns: [
    'Cannot connect to the Docker daemon',
    'PostgreSQL \\d+ did not become ready',
    'start PostgreSQL \\d+: context deadline exceeded',
    'no space left on device',
    'could not import \\S+ \\(open \\S+: no such file or directory\\)',
    'cannot allocate memory',
    'docker: Error response from daemon',
    '\\[vitest-pool[^\\]]*\\]: (?:Timeout|Failed to start)',
    'npm error (?:code )?(?:ETIMEDOUT|ECONNRESET|EAI_AGAIN|ENOTFOUND)',
    'vuln-scan: .*(?:dial tcp|i/o timeout|vulnerability database)',
  ],
  // {name, argv, paths, minutes, confirm?, lock?, fix?: {argv, paths}}, started in this order.
  checks: [],
});

const isArgv = (a) => Array.isArray(a) && a.length > 0 && a.every((x) => typeof x === 'string');
const isPaths = (p) => Array.isArray(p) && p.length > 0 && p.every((x) => typeof x === 'string' && x);

/** The effective settings (config.json `dispatcher.pre_done` over the defaults). */
export function preDoneSettings(config) {
  const s = { ...PRE_DONE_DEFAULTS, ...(config.dispatcher?.pre_done ?? {}) };
  const bad = (what) => { throw new FactoryError(`dispatcher.pre_done.${what}`); };
  for (const k of ['enabled', 'on_leaving_implement', 'auto_fix']) if (typeof s[k] !== 'boolean') bad(`${k} must be true or false`);
  if (!(s.budget_minutes > 0)) bad('budget_minutes must be a number of minutes above 0');
  if (!(s.resume_minutes >= 0)) bad('resume_minutes must be 0 or a number of minutes');
  if (!Number.isInteger(s.max_concurrent) || s.max_concurrent < 1) bad('max_concurrent must be a whole number of at least 1');
  if (!Number.isInteger(s.parallel) || s.parallel < 1) bad('parallel must be a whole number of at least 1');
  if (!Number.isInteger(s.free_incomplete_runs) || s.free_incomplete_runs < 0) bad('free_incomplete_runs must be a whole number, 0 or more');
  if (!isPaths(s.infra_patterns) && !(Array.isArray(s.infra_patterns) && !s.infra_patterns.length)) bad('infra_patterns must be an array of regular expressions');
  if (!Array.isArray(s.checks)) bad('checks must be an array');
  for (const c of s.checks) {
    if (typeof c?.name !== 'string' || !/^[\w.-]+$/.test(c.name)) bad('checks: every check needs a "name" of letters, digits, . _ -');
    if (!isArgv(c.argv)) bad(`checks.${c.name}: "argv" must be a non-empty array of strings`);
    if (!isPaths(c.paths)) bad(`checks.${c.name}: "paths" must be a non-empty array of strings`);
    if (!(c.minutes > 0)) bad(`checks.${c.name}: "minutes" must be a number above 0`);
    if (c.lock !== undefined && typeof c.lock !== 'string') bad(`checks.${c.name}: "lock" must be a string`);
    if (c.fix !== undefined && !(isArgv(c.fix?.argv) && isPaths(c.fix?.paths))) bad(`checks.${c.name}: "fix" needs "argv" and "paths"`);
  }
  return s;
}

/** The checks whose inputs these changed files are among (a build file counts for every check). */
export const selectChecks = (checks, files) => checks.filter((c) => files.some((f) => inScope(f, c.paths)));

/** Whether advancing this ticket now must be checked first. */
export function checkApplies(config, ticket) {
  const s = preDoneSettings(config);
  if (!s.enabled || ticket.type === 'meta' || !WORK_STAGES.includes(ticket.status)) return false;
  const next = nextPosition(config, ticket);
  return next.status === 'done' || (s.on_leaving_implement && ticket.status === 'in_progress' && next.status !== 'in_progress');
}

const lines = (r) => r.stdout.split('\n').map((l) => l.trim()).filter(Boolean);

async function revParse(cwd, rev) {
  const r = await git(cwd, ['rev-parse', '-q', '--verify', rev]);
  return r.code === 0 ? r.stdout.trim() : null;
}

// The pre-done check's own state, or that of another caller of the same machinery (the admission check).
const dirOf = (ctx, area = 'predone') => path.join(ctx.stateDir, area);

function alive(pid) {
  try { process.kill(pid, 0); return true; } catch (e) { return e.code === 'EPERM'; }
}

/** Take one of `max` slots, waiting until `deadline`. Returns `{index, release}`, or null. */
async function takeSlot(ctx, area, max, deadline, signal) {
  const dir = path.join(dirOf(ctx, area), 'slots');
  fs.mkdirSync(dir, { recursive: true });
  for (;;) {
    const taken = withLock(ctx, () => {
      for (let i = 0; i < max; i++) {
        const file = path.join(dir, String(i));
        let holder = null;
        try { holder = Number(fs.readFileSync(file, 'utf8')); } catch { /* free */ }
        if (holder && alive(holder)) continue;
        fs.writeFileSync(file, String(process.pid));
        return { index: i, release: () => fs.rmSync(file, { force: true }) };
      }
      return null;
    });
    if (taken) return taken;
    if (Date.now() >= deadline || signal?.aborted) return null;
    await new Promise((r) => setTimeout(r, Math.min(2000, Math.max(20, deadline - Date.now()))));
  }
}

function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(value));
  fs.renameSync(tmp, file);
}

const KEEP_MS = 7 * 86_400_000;

/** Remove logs and cached results of main that are too old to be read again. */
function prune(ctx, area) {
  for (const sub of ['logs', 'main']) {
    const dir = path.join(dirOf(ctx, area), sub);
    let names = [];
    try { names = fs.readdirSync(dir); } catch { continue; }
    for (const name of names) {
      const file = path.join(dir, name);
      try { if (Date.now() - fs.statSync(file).mtimeMs > KEEP_MS) fs.rmSync(file, { force: true }); } catch { /* gone */ }
    }
  }
}

const ONLY_FAILED = /^FAILED \S+$/;

/**
 * Run one check in `dir`. `{state: 'pass'}`, `{state: 'incomplete', why}` or `{state: 'red', findings, log}`:
 * a time limit, a stop, a signal or an infrastructure message is never red and never a pass.
 */
async function runCheck(run, check, dir, side) {
  const { ctx, settings, deadline, signal } = run;
  const left = deadline - Date.now();
  if (left < 500) return { state: 'incomplete', why: `the ${settings.budget_minutes} minute budget of this call ran out before it could run` };
  const limit = Math.min(check.minutes * 60_000, left);
  const log = path.join(dirOf(ctx, run.area), 'logs', `${run.id}-${check.name}-${side}-${runTag()}.log`);
  const identity = run.identities.get(dir);
  const started = Date.now();
  let ran;
  try {
    ran = await runLogged(check.argv, dir, log, { timeoutMs: limit, signal, env: { ...gateEnv(ctx), ...WORKER_PG_SLOTS, ...ctx.gateExtraEnv, ...settings.env } });
  } catch (err) {
    return { state: 'incomplete', why: err.message, log };
  }
  assertTreeIntact(dir, identity, log);
  const seconds = Math.round((Date.now() - started) / 1000);
  if (ran.timedOut) {
    const why = limit < check.minutes * 60_000 ? `the ${settings.budget_minutes} minute budget of this call ran out while it ran` : `it did not finish within ${check.minutes} minutes`;
    return { state: 'incomplete', why, log, seconds };
  }
  if (ran.aborted) return { state: 'incomplete', why: 'it was stopped', log, seconds };
  if (ran.code === 0) return { state: 'pass', log, seconds };
  const text = readLog(log);
  const killed = killedJobs(text);
  if (killed.length || ran.code < 0 || ran.code >= 128) return { state: 'incomplete', why: `a signal ended it (${killed.join(', ') || `exit ${ran.code}`})`, log, seconds };
  if (ran.code === 127 || /\bError 127\b/.test(text)) return { state: 'incomplete', why: 'a command it needs was not found', log, seconds };
  for (const p of settings.infra_patterns) {
    const m = new RegExp(`^.*(?:${p}).*$`, 'm').exec(text);
    if (m) return { state: 'incomplete', why: `infrastructure: ${m[0].trim().slice(0, 300)}`, log, seconds };
  }
  return { state: 'red', findings: extractFindings(text, [fs.realpathSync(dir), dir]), text, log, seconds };
}

/** The same check on the main commit, kept by tree. */
async function onMain(run, check) {
  const { ctx, mainTree, mainSha } = run;
  const file = path.join(dirOf(ctx, run.area), 'main', `${mainTree}-${check.name}.json`);
  const hit = readJson(file);
  if (hit && JSON.stringify(hit.argv) === JSON.stringify(check.argv) && Date.parse(hit.at) > ctx.now().getTime() - 6 * 3_600_000) {
    return { state: hit.state, findings: new Map(hit.findings), log: hit.log };
  }
  const dir = await run.scratch('main', mainSha);
  const r = await runCheck(run, check, dir, 'main');
  if (r.state === 'incomplete') return r;
  const findings = excuseRefFindings(r.findings ?? new Map()).kept;
  writeJson(file, { argv: check.argv, state: r.state, findings: [...findings], log: r.log, at: nowIso(ctx) });
  return { ...r, findings };
}

/** Run `body` for every check, at most `max` at once and never two of one `lock`, started in order. */
async function sideBySide(checks, max, body) {
  const waiting = [...checks];
  const running = new Map();
  while (waiting.length || running.size) {
    const held = new Set([...running.keys()].map((c) => c.lock).filter(Boolean));
    const at = running.size < max ? waiting.findIndex((c) => !held.has(c.lock)) : -1;
    if (at < 0) { await Promise.race(running.values()); continue; }
    const [check] = waiting.splice(at, 1);
    running.set(check, body(check).finally(() => running.delete(check)));
  }
}

/** Judge one check of the candidate against main: pass, fail (what is new) or incomplete. */
async function judge(run, check) {
  const kept1 = run.red[check.name];
  const first = kept1 ? { ...kept1, findings: new Map(kept1.findings), text: readLog(kept1.log) } : await runCheck(run, check, run.cand, 'branch');
  if (first.state !== 'red') return first;
  // Kept until judged: a call whose time runs out on main's run must not start over with the branch's.
  run.red[check.name] = { state: 'red', findings: [...first.findings], log: first.log, seconds: first.seconds };
  const main = await onMain(run, check);
  if (main.state === 'incomplete') return { ...main, why: `it fails on the branch, and its run on ${run.mainName} could not finish: ${main.why}` };
  const { kept, ownKeys } = excuseRefFindings(first.findings, [run.branch]);
  const base = new Map(main.state === 'red' ? main.findings : []);
  for (const k of ownKeys) base.delete(k);
  let fresh = newFindings(base, kept);
  if (main.state === 'red') {
    if (!kept.size && !first.findings.size) {
      return { state: 'incomplete', why: `it fails on the branch and on ${run.mainName} with no recognisable finding, so the two cannot be compared`, log: first.log };
    }
    if (!fresh.length) return { state: 'pass', note: `red, but ${run.mainName} shows the same (${main.log})`, log: first.log, seconds: first.seconds };
  }
  if (check.confirm) {
    const again = await runCheck(run, check, run.cand, 'branch-again');
    if (again.state === 'incomplete') return again;
    const seen = excuseRefFindings(again.findings ?? new Map(), [run.branch]).kept;
    fresh = fresh.filter((f) => seen.has(f.key));
    if (again.state === 'pass' || (!fresh.length && seen.size)) return { state: 'pass', note: `the findings did not reproduce on a second run (${first.log})`, log: again.log };
  }
  return { state: 'fail', findings: fresh.map((f) => f.key), text: first.text, log: first.log, seconds: first.seconds };
}

/**
 * Run a check's generator on the candidate and, when it changes only its own paths and the check then
 * passes, commit the result to the ticket branch (fast-forward in the ticket's worktree, so git itself
 * refuses to overwrite anything uncommitted). Returns the new branch commit, or the reason it was not.
 */
async function autoFix(run, check) {
  const { ctx } = run;
  if (run.renumbered) return { why: 'a migration was renumbered for this run, so the candidate is not what the branch would hold' };
  const at = await revParse(run.cand, 'HEAD');
  const undo = async () => { await git(run.cand, ['reset', '--hard', '-q', at]); await git(run.cand, ['clean', '-fdq']); };
  const made = await runCheck(run, { ...check, argv: check.fix.argv }, run.cand, 'fix');
  if (made.state !== 'pass') { await undo(); return { why: `${check.fix.argv.join(' ')} did not succeed (${made.log})` }; }
  const status = await git(run.cand, ['status', '--porcelain', '--no-renames', '-uall']);
  const changed = status.stdout.split('\n').filter(Boolean).map((l) => l.slice(3));
  const generated = (f) => check.fix.paths.some((p) => (p.startsWith('*.') ? f.endsWith(p.slice(1)) : p.endsWith('/') ? f.startsWith(p) : f === p));
  const outside = changed.filter((f) => !generated(f));
  if (!changed.length || outside.length) {
    await undo();
    return { why: changed.length ? `${check.fix.argv.join(' ')} also changed ${outside.join(', ')}` : `${check.fix.argv.join(' ')} changed nothing` };
  }
  const again = await runCheck(run, check, run.cand, 'branch-fixed');
  if (again.state !== 'pass') { await undo(); return { why: `the check still does not pass after ${check.fix.argv.join(' ')}` }; }
  const worktree = getEntity(ctx, 'tickets', run.ticket)?.links?.worktree ?? worktreePath(ctx, run.ticket);
  if (!fs.existsSync(worktree) || (await revParse(worktree, 'HEAD')) !== run.head) { await undo(); return { why: `the ticket worktree is not at ${run.head.slice(0, 12)}` }; }
  const dirty = await git(worktree, ['status', '--porcelain', '--untracked-files=no']);
  if (dirty.stdout.trim()) { await undo(); return { why: 'the ticket worktree has uncommitted changes' }; }
  await git(run.cand, ['add', '--', ...changed]);
  // The branch gets: the merge with main (when main had moved), then one commit with the generated files.
  const behind = (await git(run.cand, ['merge-base', '--is-ancestor', run.mainSha, run.head])).code !== 0;
  let parent = run.head;
  if (behind) {
    const m = await git(run.cand, ['commit-tree', `${at}^{tree}`, '-p', run.head, '-p', run.mainSha, '-m', `Merge ${run.mainName} into ${run.branch}`]);
    if (m.code !== 0) { await undo(); return { why: `git commit-tree failed: ${m.stderr.trim()}` }; }
    parent = m.stdout.trim();
  }
  const tree = (await git(run.cand, ['write-tree'])).stdout.trim();
  const c = await git(run.cand, ['commit-tree', tree, '-p', parent, '-m', `chore: regenerate ${changed.join(', ')} (${check.fix.argv.join(' ')}, pre-done check)`]);
  if (c.code !== 0) { await undo(); return { why: `git commit-tree failed: ${c.stderr.trim()}` }; }
  const commit = c.stdout.trim();
  const moved = await git(worktree, ['merge', '--ff-only', '-q', commit]);
  if (moved.code !== 0) { await undo(); return { why: `the ticket worktree could not be fast-forwarded: ${moved.stderr.trim().split('\n')[0]}` }; }
  await git(run.cand, ['reset', '--hard', '-q', commit]);
  return { commit, changed };
}

/** The merge result of the branch and main, built as the gate builds it (colliding migrations renumbered). */
async function buildCandidate(run) {
  const dir = await run.scratch('cand', run.mainSha);
  const merged = await git(dir, ['merge', '--no-ff', '--no-edit', run.head], { timeoutMs: 300_000 });
  if (merged.code !== 0) {
    const files = lines(await git(dir, ['diff', '--name-only', '--diff-filter=U']));
    if (files.length) return { conflict: files };
    throw new FactoryError(`pre-done: the trial merge failed without a conflict: ${(merged.stderr || merged.stdout).trim().split('\n')[0]}`);
  }
  const numbering = preMergeSettings(run.ctx.config).numbering;
  if (numbering) {
    const names = async (ref) => lines(await git(dir, ['ls-tree', '--name-only', ref, `${numbering.dir}/`])).map((l) => path.basename(l)).filter((n) => n.endsWith('.sql'));
    const added = lines(await git(dir, ['diff', '--name-only', '--diff-filter=A', run.mainSha, 'HEAD', '--', `${numbering.dir}/`])).map((l) => path.basename(l)).filter((n) => n.endsWith('.sql'));
    const onTheMain = await names(run.mainSha);
    const plan = planRenumber(onTheMain, added.filter((n) => !onTheMain.includes(n)));
    if (plan.length && await applyMigrationRenumber(dir, plan, numbering.dir, run.mainSha)) {
      const c = await git(dir, ['commit', '-q', '-m', 'chore: migrations: renumbered for the pre-done check']);
      if (c.code === 0) run.renumbered = plan;
    }
  }
  return { dir };
}

const tail = (text, n) => text.trimEnd().split('\n').slice(-n).join('\n');

function describe(run, result) {
  const out = [];
  const head = `${run.branch} ${run.head.slice(0, 12)} merged with ${run.mainName} ${run.mainSha.slice(0, 12)}`;
  if (result.state === 'pass') out.push(`pre-done check passed: ${head}.`);
  else if (result.state === 'fail') out.push(`pre-done check FAILED: ${run.ticket} did not advance. Checked ${head}.`);
  else out.push(`pre-done check INCOMPLETE (not a pass, not a failure of your work): ${run.ticket} did not advance. Checked ${head}.`);
  if (result.conflict) {
    out.push(`${run.branch} conflicts with ${run.mainName} in: ${result.conflict.join(', ')}`, `Merge ${run.mainName} into the branch, resolve, commit, and advance again.`);
  }
  for (const f of run.fixed) out.push(`regenerated and committed to ${run.branch}: ${f.changed.join(', ')} (${f.argv.join(' ')}, commit ${f.commit.slice(0, 12)})`);
  if (run.renumbered) out.push(`migrations renumbered for this run, as the merge gate would: ${run.renumbered.map((r) => `${r.from} -> ${r.to}`).join(', ')}`);
  for (const c of result.checks) {
    const time = c.seconds === undefined ? '' : ` (${c.seconds} s)`;
    if (c.state === 'pass') out.push(`  ok    ${c.name}${c.cached ? ' (passed on this tree already)' : time}${c.note ? `: ${c.note}` : ''}`);
    else if (c.state === 'incomplete') out.push(`  ??    ${c.name}: ${c.why}${c.log ? ` [${c.log}]` : ''}`);
    else {
      out.push(`  FAIL  ${c.name}${time}: reproduce on the merge of ${run.mainName} into your branch with \`${c.argv.join(' ')}\`. Log: ${c.log}`);
      for (const f of c.findings.slice(0, 40)) out.push(`          ${f}`);
      if (c.findings.length > 40) out.push(`          … ${c.findings.length - 40} more`);
      if (!c.findings.some((f) => !ONLY_FAILED.test(f))) out.push(tail(c.text ?? '', 40));
      if (c.fixWhy) out.push(`          not fixed automatically: ${c.fixWhy}`);
    }
  }
  if (result.why) out.push(result.why);
  if (result.state === 'fail') out.push('Fix the cause in the code (never weaken, skip or edit a check to get green), commit, and advance again.');
  if (result.state === 'incomplete') out.push('Run the same advance command again: checks that passed are not repeated. If it keeps ending like this, write a handoff and stop.');
  if (run.dirty) out.push('Note: your worktree has uncommitted changes; they were not checked.');
  return out.join('\n');
}

/**
 * Run the pre-done check for a ticket's branch. Changes no ticket status; records the outcome in
 * `ticket.pre_done`. Another caller (`lib/admission.mjs`) passes its own `settings` and `area` (state, slots and
 * scratch worktrees of its own) and `record: false`: nothing is written on the ticket or the board.
 * @param {object} ctx
 * @param {object} ticket
 * @param {{signal?: AbortSignal, runId?: string|null, say?: (s: string) => void, settings?: object, area?: string, record?: boolean}} [opts]
 * @returns {Promise<{state: 'pass'|'fail'|'incomplete'|'skip', head?: string, main?: string, report: string, checks?: object[]}>}
 */
export async function runPreDone(ctx, ticket, { signal, runId = null, say = () => {}, settings = preDoneSettings(ctx.config), area = 'predone', record = true } = {}) {
  const deadline = Date.now() + settings.budget_minutes * 60_000;
  const mainName = ctx.config.dispatcher.main_branch;
  const branch = branchName(ticket.id);
  const head = await revParse(ctx.root, `refs/heads/${branch}^{commit}`);
  if (!head) return { state: 'skip', report: `pre-done check: no branch ${branch}; nothing to check` };
  const current = await revParse(ctx.root, `refs/heads/${mainName}^{commit}`);
  if (!current) throw new FactoryError(`pre-done: no ${mainName} branch`);
  if (lines(await git(ctx.root, ['rev-list', '--max-count=1', `${current}..${head}`])).length === 0) {
    return { state: 'skip', head, report: `pre-done check: ${branch} has nothing ${mainName} lacks` };
  }

  prune(ctx, area);
  const ledgerFile = path.join(dirOf(ctx, area), `${ticket.id}.json`);
  const ledger = readJson(ledgerFile) ?? {};
  const resume = ledger.state === 'incomplete' && ledger.head === head
    && ctx.now().getTime() - Date.parse(ledger.at) < settings.resume_minutes * 60_000
    && await revParse(ctx.root, `${ledger.main}^{commit}`);
  const run = {
    ctx, settings, area, deadline, signal, ticket: ticket.id, id: `${ticket.id}-${runTag()}`, branch, head, mainName,
    mainSha: resume ? ledger.main : current, fixed: [], renumbered: null, identities: new Map(), red: {},
  };
  run.mainTree = await revParse(ctx.root, `${run.mainSha}^{tree}`);
  const worktree = ticket.links?.worktree;
  run.dirty = Boolean(worktree && fs.existsSync(worktree) && (await git(worktree, ['status', '--porcelain', '--untracked-files=no'])).stdout.trim());
  const dirs = new Map(); // scratch worktree -> the promise that made it (checks side by side share one)
  run.scratch = async (kind, sha) => {
    // Named by the slot, which one call holds at a time: Go's build cache is keyed by path, so a fresh name per call
    // would compile the whole module again every time.
    const dir = path.resolve(ctx.root, ctx.config.dispatcher.worktree_root, `.${area}`, `${kind}-slot${slot.index}`);
    if (!dirs.has(dir)) dirs.set(dir, addDetached(ctx, dir, sha).then((identity) => run.identities.set(dir, identity)));
    await dirs.get(dir);
    return dir;
  };

  const result = { state: 'pass', checks: [] };
  let slot = null;
  let passed = [];
  let tree = null;
  try {
    slot = await takeSlot(ctx, area, settings.max_concurrent, deadline, signal);
    if (!slot) {
      result.state = 'incomplete';
      result.why = `no free check slot: ${settings.max_concurrent} other check run(s) held them for the whole call`;
    } else {
      const built = await buildCandidate(run);
      if (built.conflict) {
        result.state = 'fail';
        result.conflict = built.conflict;
      } else {
        run.cand = built.dir;
        tree = await revParse(run.cand, 'HEAD^{tree}');
        passed = ledger.tree === tree ? ledger.passed ?? [] : [];
        run.red = ledger.tree === tree && resume ? Object.fromEntries(Object.entries(ledger.red ?? {}).filter(([, r]) => fs.existsSync(r.log))) : {};
        const files = lines(await git(run.cand, ['diff', '--name-only', run.mainSha, 'HEAD']));
        const selected = selectChecks(settings.checks, files);
        const done = new Map();
        const one = async (check) => {
          if (passed.includes(check.name)) return { state: 'pass', cached: true };
          say(`pre-done check: running ${check.name} …`);
          try {
            return await judge(run, check);
          } catch (err) {
            return { state: 'incomplete', why: `the check could not run: ${err.message}` };
          }
        };
        const note = (check, r) => {
          done.set(check.name, { name: check.name, argv: check.argv, ...r });
          if (r.state === 'pass' && !passed.includes(check.name)) passed.push(check.name);
        };
        // A fix changes the tree every other check reads, so the checks that have one go first, alone.
        for (const check of selected.filter((c) => c.fix)) {
          let r = await one(check);
          if (r.state === 'fail' && settings.auto_fix) {
            const fix = await autoFix(run, check);
            if (fix.commit) {
              run.head = fix.commit;
              run.fixed.push({ ...fix, argv: check.fix.argv });
              tree = await revParse(run.cand, 'HEAD^{tree}');
              passed = [];
              run.red = {};
              r = { state: 'pass', note: 'after regenerating', seconds: r.seconds };
            } else r.fixWhy = fix.why;
          }
          note(check, r);
        }
        await sideBySide(selected.filter((c) => !c.fix), settings.parallel, async (check) => note(check, await one(check)));
        result.checks = selected.map((c) => done.get(c.name));
        if (result.checks.some((c) => c.state === 'fail')) result.state = 'fail';
        else if (result.checks.some((c) => c.state === 'incomplete')) result.state = 'incomplete';
      }
    }
  } catch (err) {
    // Anything that kept the check from running is the factory's failure, never the ticket's.
    result.state = 'incomplete';
    result.why = `the check could not run: ${err.message}`;
  } finally {
    for (const dir of dirs.keys()) await dropWorktree(ctx, dir);
    slot?.release();
  }

  writeJson(ledgerFile, { state: result.state, head: run.head, main: run.mainSha, tree: tree ?? ledger.tree ?? null, passed: tree ? passed : ledger.passed ?? [], red: result.state === 'incomplete' ? run.red : {}, at: resume && result.state === 'incomplete' ? ledger.at : nowIso(ctx) });
  const report = describe(run, result);
  if (record) {
    updateEntity(ctx, 'tickets', ticket.id, (t) => {
      const before = t.pre_done?.state === 'incomplete' && t.pre_done.head === run.head ? t.pre_done.count : 0;
      t.pre_done = { state: result.state, head: run.head, main: run.mainSha, at: nowIso(ctx), run: runId, count: result.state === 'incomplete' ? before + 1 : 0 };
    });
    const named = result.conflict ? 'conflict with main' : result.checks.filter((c) => c.state !== 'pass').map((c) => c.name).join(', ') || result.why || '';
    appendEvent(ctx, { actor: 'dispatcher', kind: 'ticket', ticket: ticket.id, run: runId, text: `${ticket.id} pre-done check ${result.state}${named && result.state !== 'pass' ? `: ${named}` : ''}` });
    if (result.state !== 'pass') addNote(ctx, ticket.id, 'factory', report.slice(0, 6000));
  }
  return { state: result.state, head: run.head, main: run.mainSha, report, checks: result.checks };
}
