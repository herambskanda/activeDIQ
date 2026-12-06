// The merge queue (T-1296): which finished ticket goes through the pre-merge gate next, and what the
// board shows of the line. One gate run takes 40-75 minutes, so the order matters: pick by ticket ID
// and a P3 waits ahead of a P0 and ahead of a done ticket that blocked work is waiting on.
import { isCodeType } from './flows.mjs';
import { listEntities, readMergeDrain } from './store.mjs';

/** A ticket with this tag is never merged (security-disclosure runbook §6). */
export const EMBARGO_TAG = 'embargoed';

/**
 * Merge plan 5.8: with `dispatcher.park_new_work` on, a ticket the dispatcher started under `hold_ready` carries this tag
 * and, once finished, waits outside the merge queue. Turning `park_new_work` off releases every parked ticket at once.
 */
export const PARKED_TAG = 'parked';

/** Why a finished ticket is kept out of the merge queue: `embargoed`, `parked`, or null (it may merge). */
export function mergeHold(ticket, config) {
  const tags = ticket.tags ?? [];
  if (tags.includes(EMBARGO_TAG)) return EMBARGO_TAG;
  if (tags.includes(PARKED_TAG) && config?.dispatcher?.park_new_work === true) return PARKED_TAG;
  return null;
}

/**
 * A ticket with this tag goes to the very front of the merge line, ahead of waiting dependents and
 * priority. For a fix to the gate itself (a test that makes every run slow, a conflict hot spot) that
 * would otherwise sit behind every ticket other work waits on. A director sets it with
 * `ticket set ID tags=...` (which replaces the tag list, so keep the existing tags).
 */
export const GATE_FIRST_TAG = 'gate-first';

/** Lower sorts first. Unknown priorities go last. */
function priorityRank(priority) {
  const n = Number(/^P(\d+)$/.exec(priority ?? '')?.[1]);
  return Number.isFinite(n) ? n : Number.MAX_SAFE_INTEGER;
}

/** When the ticket last reached `done` (ms); falls back to `updated`, then 0. */
export function doneAtMs(ticket) {
  const entry = [...(ticket.history ?? [])].reverse().find((h) => h.to === 'done');
  const t = Date.parse(entry?.ts ?? ticket.updated ?? '');
  return Number.isFinite(t) ? t : 0;
}

/** Ticket IDs named in the note of the transition that blocked `ticket` (not itself). */
export function blockNoteRefs(ticket) {
  const entry = [...(ticket.history ?? [])].reverse().find((h) => h.to === 'blocked');
  const ids = new Set(String(entry?.note ?? '').match(/\bT-\d{4}\b/g) ?? []);
  ids.delete(ticket.id);
  return ids;
}

/**
 * Order done tickets for the gate: (0) tickets tagged `gate-first`, then (1) tickets that a blocked or
 * ready ticket lists in `depends_on`, then (2) priority, P0 first, then (3) the earliest done time,
 * then ticket ID. Pure; does not mutate.
 * @param {object[]} done done tickets to order
 * @param {object[]} all every ticket (to find the waiting dependents)
 * @returns {object[]}
 */
export function orderDoneQueue(done, all) {
  const awaited = new Set();
  const doneIds = new Set(done.map((t) => t.id));
  for (const t of all) {
    if (t.status === 'blocked' || t.status === 'ready') for (const id of t.depends_on ?? []) awaited.add(id);
    // T-1817: a worker that blocks on "T-nnnn is done but not on main" rarely sets depends_on, so the
    // block note is the only link. Without this, four such tickets sat 70-250 places back for 10 days.
    if (t.status === 'blocked') for (const id of blockNoteRefs(t)) if (doneIds.has(id)) awaited.add(id);
  }
  const key = (t) => [(t.tags ?? []).includes(GATE_FIRST_TAG) ? 0 : 1, awaited.has(t.id) ? 0 : 1, priorityRank(t.priority), doneAtMs(t)];
  return [...done].sort((a, b) => {
    const ka = key(a), kb = key(b);
    for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return ka[i] - kb[i];
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });
}

/**
 * What the board shows: the done code tickets still to go through the gate (in gate order, not
 * counting ones already in a gate lane), the lane(s) in flight (T-1297's merge train has several
 * tickets per lane; T-2210's `pre_merge.concurrency` can run more than one lane at once — `in_gate`
 * is the first lane, for callers that only know about one; `in_gates` is all of them), and when
 * main last took a merge, and the merge drain when one is on (`factory drain`).
 * @param {object} ctx
 * @param {object} dispatcherState result of readDispatcherState
 * @param {boolean} dispatcherAlive a stale gate record from a dead dispatcher is not shown
 * @returns {{waiting: string[], held: {id: string, after: string[]}[], in_gate: {id: string, ids: string[], started_at: string, later?: string[]}|null,
 *   in_gates: {id: string, ids: string[], started_at: string, later?: string[]}[], last_merged_at: string|null,
 *   drain: {until: string, reason: string|null, by: string|null}|null}}
 */
export function buildMergeQueue(ctx, dispatcherState, dispatcherAlive) {
  const all = listEntities(ctx, 'tickets');
  const lanes = dispatcherAlive ? dispatcherState.merge_gates ?? [] : [];
  const members = (gate) => (gate.tickets?.length ? gate.tickets : [gate.ticket]);
  const claimed = new Set(lanes.flatMap(members));
  const byId = new Map(all.map((t) => [t.id, t]));
  // A lane keeps its whole train while a refused one is split into further runs: show what is under test now, and
  // apart from it the members still to be tested. A member that has merged meanwhile, or was sent back, is neither.
  const inGates = lanes.map((gate) => {
    const open = members(gate).filter((id) => {
      const t = byId.get(id);
      if (!t) return true;
      return t.status === 'done' && !(t.links?.merged && Date.parse(t.links.merged) >= Date.parse(gate.started_at));
    });
    if (!open.length) return null;
    const testing = open.filter((id) => !gate.now || gate.now.tickets.includes(id));
    const ids = testing.length ? testing : open; // between two runs of a split
    return {
      id: ids[0], ids, started_at: (testing.length && gate.now?.started_at) || gate.started_at,
      ...(open.length > ids.length ? { later: open.filter((id) => !ids.includes(id)) } : {}),
    };
  }).filter(Boolean);
  const waiting = orderDoneQueue(
    all.filter((t) => t.status === 'done' && isCodeType(ctx.config, t.type) && t.links?.worktree
      && !mergeHold(t, ctx.config) && !claimed.has(t.id) && !(t.merge_after ?? []).length),
    all,
  ).map((t) => t.id);
  // Step 2a: a ticket held back because it clashes with another member of its train is not "waiting" for the gate.
  const held = all.filter((t) => t.status === 'done' && (t.merge_after ?? []).length && !claimed.has(t.id))
    .map((t) => ({ id: t.id, after: [...t.merge_after] }));
  const merged = all.map((t) => t.links?.merged).filter(Boolean).sort();
  const drain = readMergeDrain(ctx);
  return {
    waiting,
    held,
    in_gate: inGates[0] ?? null,
    in_gates: inGates,
    last_merged_at: merged.at(-1) ?? null,
    drain: drain.on ? { until: drain.until, reason: drain.reason, by: drain.by } : null,
  };
}
