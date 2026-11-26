// Which work the dispatcher launches next. Pure: given a snapshot of the state, the time and the
// config, it returns the candidates for the free slots. No I/O, no clock.
import { claimBlockers, indexById, isOpen } from './tickets.mjs';
import { currentRole, isCodeType } from './flows.mjs';
import { localDate } from './store.mjs';
import { setting } from './settings.mjs';
import { PARKED_TAG } from './mergequeue.mjs';

const RANK = { P0: 0, P1: 1, P2: 2, P3: 3 };
/** Auto-created meta work competes in the ready pool at these priorities (see README "Development"). */
const META_PRIORITY = { triage: 'P0', grooming: 'P1', digest: 'P1' };
const STAGE_ORDER = { review: 0, qa: 1 };

/** A ticket that already went through review, qa or done once: old work coming back, not new work. */
// hold_ready lets fix tickets through (merge plan 5.6): a ticket tagged for fixing main, and every ticket that
// depends (directly or through others) on one, even after it is done, is not held, or a red main could never be repaired while the hold is on.
export const HOLD_EXEMPT_TAGS = ['main-red', 'gate-first'];
export function holdExempt(tickets, tags = HOLD_EXEMPT_TAGS) {
  const all = [...tickets.values()];
  const out = new Set(all.filter((t) => (t.tags ?? []).some((x) => tags.includes(x))).map((t) => t.id));
  for (let grew = true; grew;) {
    grew = false;
    for (const t of all) {
      if (!out.has(t.id) && t.status !== 'done' && (t.depends_on ?? []).some((d) => out.has(d))) { out.add(t.id); grew = true; }
    }
  }
  return out;
}

const startedBefore = (t) => (t.history ?? []).some((h) => h.to === 'review' || h.to === 'qa' || h.to === 'done');

const byPriority = (a, b) => (RANK[a.priority] ?? 9) - (RANK[b.priority] ?? 9)
  || String(a.created).localeCompare(String(b.created))
  || a.id.localeCompare(b.id);

/**
 * Why the dispatcher must not launch anything now, or null.
 * @param {{control?: {paused?: boolean}, dispatcher?: {backoff_until?: string|null, runs_today?: {date: string|null, count: number}}, disk_free_bytes?: number|null}} state
 * @param {Date} now
 * @param {object} config
 * @returns {string|null}
 */
export function launchGate(state, now, config) {
  if (state.control?.paused) return 'paused';
  const until = state.dispatcher?.backoff_until;
  if (until && Date.parse(until) > now.getTime()) return `backing off until ${until}`;
  const today = state.dispatcher?.runs_today;
  const count = today?.date === localDate(now) ? today.count : 0;
  if (count >= config.dispatcher.daily_run_cap) return `daily run cap reached (${count}/${config.dispatcher.daily_run_cap})`;
  const minGb = config.dispatcher.min_free_disk_gb;
  const free = state.disk_free_bytes;
  if (minGb && typeof free === 'number' && free < minGb * 2 ** 30) {
    return `low disk space (${(free / 2 ** 30).toFixed(1)} GB free, launches need ${minGb} GB)`;
  }
  return null;
}

/**
 * Meta tickets the dispatcher would create now: triage, grooming and the daily digest. Never more
 * than one open ticket of each kind.
 * @param {object} state tickets, decisions, feedback
 * @param {Date} now
 * @param {object} config
 * @returns {Array<object>} proposals {kind, owner, priority, title, summary, body, acceptance, tags, meta}
 */
export function metaProposals(state, now, config) {
  const d = config.dispatcher;
  const metas = state.tickets.filter((t) => t.type === 'meta');
  const ofKind = (kind) => metas.filter((t) => t.tags?.includes(kind));
  const isOpenKind = (kind) => ofKind(kind).some(isOpen);
  const coolingDown = (kind, minutes) => ofKind(kind).some((t) => now.getTime() - Date.parse(t.created) < minutes * 60_000);
  const out = [];

  if (!isOpenKind('triage') && !coolingDown('triage', d.triage_cooldown_minutes ?? 0)) {
    const retriageMs = setting(config, 'blocked_retriage_hours') * 3_600_000;
    const decisions = state.decisions.filter((x) => (x.status === 'answered' || x.status === 'defaulted') && !x.applied).map((x) => x.id);
    const feedback = state.feedback.filter((f) => f.status === 'new').map((f) => f.id);
    const blocked = state.tickets
      .filter((t) => t.status === 'blocked' && !(t.type === 'meta' && t.tags?.includes('triage'))
        && (!t.triaged_at || now.getTime() - Date.parse(t.triaged_at) >= retriageMs))
      .map((t) => t.id);
    if (decisions.length + feedback.length + blocked.length > 0) {
      out.push({
        kind: 'triage', owner: 'factory-director', priority: META_PRIORITY.triage,
        title: `Triage: ${decisions.length} answers · ${feedback.length} feedback · ${blocked.length} blocked`,
        summary: 'Propagate the CEO\'s answers and feedback and decide what to do with blocked tickets.',
        body: [
          `Decisions answered or defaulted, not yet applied: ${decisions.join(', ') || 'none'}`,
          `New feedback: ${feedback.join(', ') || 'none'}`,
          `Blocked tickets: ${blocked.join(', ') || 'none'}`,
        ].join('\n'),
        acceptance: ['Given the listed items, when triage ends, then every decision is applied, every feedback item is triaged and every blocked ticket has a next step.'],
        tags: ['triage'], meta: { kind: 'triage', decisions, feedback, blocked },
      });
    }
  }

  if (!isOpenKind('grooming') && !coolingDown('grooming', d.grooming_cooldown_minutes ?? 0)) {
    const work = state.tickets.filter((t) => t.type !== 'meta');
    const ready = work.filter((t) => t.status === 'ready').length;
    const backlog = work.filter((t) => t.status === 'backlog').map((t) => t.id);
    if (ready < d.grooming_min_ready && backlog.length > 0) {
      out.push({
        kind: 'grooming', owner: 'project-manager', priority: META_PRIORITY.grooming,
        title: `Groom the backlog: ${ready} ready, ${backlog.length} in backlog`,
        summary: `Fewer than ${d.grooming_min_ready} tickets are ready; refine backlog tickets so the factory does not run dry.`,
        body: `Ready now: ${ready} (minimum ${d.grooming_min_ready}).\nBacklog: ${backlog.join(', ')}`,
        acceptance: [`Given the backlog, when grooming ends, then at least ${d.grooming_min_ready} tickets are ready or nothing more can be made ready.`],
        tags: ['grooming'], meta: { kind: 'grooming', ready, min_ready: d.grooming_min_ready, backlog },
      });
    }
  }

  const today = localDate(now);
  if (now.getHours() >= d.digest_hour_local && !isOpenKind('digest')
    && !ofKind('digest').some((t) => localDate(new Date(t.created)) === today)) {
    out.push({
      kind: 'digest', owner: 'project-manager', priority: META_PRIORITY.digest,
      title: `Digest: ${today}`,
      summary: `Write the daily digest for ${today}.`,
      body: `Write factory/reports/digest-${today}.md.`,
      acceptance: [`Given today's activity, when the ticket ends, then factory/reports/digest-${today}.md exists and states facts only.`],
      tags: ['digest'], meta: { kind: 'digest', date: today },
    });
  }
  return out;
}

/**
 * Stable key of a candidate (used to skip a candidate that could not be launched this tick).
 * @param {{ticket: {id: string}|null, create?: {kind: string}}} candidate
 */
export function candidateKey(candidate) {
  return candidate.ticket ? candidate.ticket.id : `meta:${candidate.create.kind}`;
}

/**
 * T-1617: worker slots available right now. While a pre-merge gate run is in flight
 * (`state.dispatcher.merge_gates`, one entry per gate lane, T-2210), `pre_merge.reserved_slots` of the `max_parallel` slots are held back
 * so the gate's own `make ci` is not starved of CPU/disk by agent builds. Always leaves one slot.
 * Workers already running are never stopped; the cap only limits new launches.
 */
export function workerSlots(state, config) {
  const max = config.dispatcher.max_parallel;
  const reserved = config.dispatcher.pre_merge?.reserved_slots ?? 0;
  if (!reserved || !state.dispatcher?.merge_gates?.length) return max;
  return Math.max(1, max - reserved);
}

/**
 * Pick the candidates for the free worker slots, in this order:
 * 1. review, then qa tickets without a running session;
 * 2. in_progress tickets without a running session (handoff continuations first);
 * 3. ready tickets (priority, then age) whose dependencies are done and on main (`state.unmerged` names
 *    the done ones whose branch is not) and whose decisions are answered,
 *    competing with the meta tickets the dispatcher would create (triage, grooming, digest).
 *
 * @param {object} state {tickets, decisions, feedback, runs, control, dispatcher, sharedCheckout?, skip?, unmerged?}
 * @param {Date} now
 * @param {object} config
 * @returns {Array<{kind: string, ticket: object|null, create?: object, role: string, stage: string, continuation: boolean}>}
 */
export function selectCandidates(state, now, config) {
  if (launchGate(state, now, config)) return [];
  const running = state.runs.filter((r) => r.status === 'running');
  const free = workerSlots(state, config) - running.length;
  if (free <= 0) return [];

  const busy = new Set(running.map((r) => r.ticket));
  const skip = state.skip ?? new Set();
  const tickets = indexById(state.tickets);
  const decisions = indexById(state.decisions);
  const unmerged = state.unmerged ?? new Set(); // done tickets whose branch is not on main yet (T-1266)
  const idle = (t) => !busy.has(t.id) && !skip.has(t.id);
  const inflight = (t) => ({ ticket: t, role: currentRole(config, t), stage: t.status, continuation: Boolean(t.handoff?.pending) });

  const ordered = [];
  state.tickets
    .filter((t) => (t.status === 'review' || t.status === 'qa') && idle(t))
    .sort((a, b) => STAGE_ORDER[a.status] - STAGE_ORDER[b.status] || byPriority(a, b))
    .forEach((t) => ordered.push({ kind: t.status, ...inflight(t) }));

  state.tickets
    .filter((t) => t.status === 'in_progress' && idle(t))
    .sort((a, b) => Number(Boolean(b.handoff?.pending)) - Number(Boolean(a.handoff?.pending)) || byPriority(a, b))
    .forEach((t) => ordered.push({ kind: t.handoff?.pending ? 'continuation' : 'resume', ...inflight(t) }));

  // dispatcher.only_milestone (CEO scope lock): only that milestone's ready tickets are launched. Work already
  // in flight (review, qa, in_progress) finishes either way, and meta tickets (triage, grooming) are unaffected.
  // dispatcher.hold_ready (merge plan 4.4): no NEW work starts. Ready tickets that were never started and the grooming
  // ticket (which makes more ready tickets) are held; a ready ticket that already reached review, qa or done (a refused or
  // unblocked one) is old work and still runs; review, qa, rework, continuations, triage and the digest still run.
  const hold = config.dispatcher.hold_ready === true;
  const only = config.dispatcher.only_milestone ?? null;
  const exempt = hold ? holdExempt(tickets, config.dispatcher.hold_ready_exempt_tags ?? HOLD_EXEMPT_TAGS) : new Set();
  // dispatcher.park_new_work (merge plan 5.8, with hold_ready): never-started ready tickets may start, at most park_max_parallel
  // parked-ticket workers at once, and what they finish waits outside the merge queue (tag `parked`).
  const park = hold && config.dispatcher.park_new_work === true;
  const isParkStart = (t) => park && !startedBefore(t) && !exempt.has(t.id);
  const pool = state.tickets
    .filter((t) => t.status === 'ready' && idle(t) && (!hold || startedBefore(t) || exempt.has(t.id) || park))
    .filter((t) => only === null || t.milestone === only)
    .filter((t) => {
      const b = claimBlockers(t, tickets, decisions, unmerged);
      return b.deps.length === 0 && b.unmerged.length === 0 && b.decisions.length === 0;
    })
    .map((t) => ({ sort: t, candidate: { kind: 'ready', ticket: t, role: t.owner, stage: 'in_progress', continuation: false, ...(isParkStart(t) ? { park: true } : {}) } }));
  for (const p of metaProposals(state, now, config)) {
    if (hold && p.kind === 'grooming') continue;
    const candidate = { kind: 'meta', ticket: null, create: p, role: p.owner, stage: 'in_progress', continuation: false };
    if (!skip.has(candidateKey(candidate))) {
      pool.push({ sort: { priority: p.priority, created: now.toISOString(), id: candidateKey(candidate) }, candidate });
    }
  }
  pool.sort((a, b) => byPriority(a.sort, b.sort)).forEach((p) => ordered.push(p.candidate));

  const sharedCode = (c) => state.sharedCheckout && c.ticket && isCodeType(config, c.ticket.type);
  let codeRunning = running.filter((r) => isCodeType(config, tickets.get(r.ticket)?.type)).length > 0 && state.sharedCheckout;
  const picks = [];
  // park_max_parallel (default 2) caps every worker on a parked ticket, new starts and their review, qa and rework alike.
  const parkCap = Number(config.dispatcher.park_max_parallel ?? 2);
  const isParked = (c) => Boolean(c.park) || (park && c.ticket && (c.ticket.tags ?? []).includes(PARKED_TAG));
  let parkedBusy = park ? running.filter((r) => (tickets.get(r.ticket)?.tags ?? []).includes(PARKED_TAG)).length : 0;
  for (const c of ordered) {
    if (picks.length >= free) break;
    if (isParked(c)) {
      if (parkedBusy >= parkCap) continue;
      parkedBusy++;
    }
    if (sharedCode(c)) {
      if (codeRunning) continue;
      codeRunning = true;
    }
    picks.push(c);
  }
  return picks;
}
