// How many conflicting tickets may be sent back to their owners right now (`pre_merge.conflict_reopen`). A conflict is
// cheap to find (`git merge-tree`) but expensive to hand back: every reopened ticket starts workers (2026-12-02: 69 of
// 155 waiting tickets conflicted with main). The rest stay `done`, held out of the pre-screen and the merge trains.
// The count lives on the tickets (`conflict_reopened_at`), so it survives restarts.

const HOUR_MS = 3_600_000;
/** After this long a reopened ticket no longer holds a place: a stuck one must not stop all the others. */
export const OPEN_COUNTS_MS = 24 * HOUR_MS;
const WORKING = new Set(['ready', 'in_progress', 'review', 'qa']);

/**
 * @param {object[]} tickets every ticket
 * @param {number} nowMs
 * @param {{per_hour: number, max_open: number}} limit
 * @param {string} [field] the ticket field that holds when it was sent back for this reason
 * @returns {number}
 */
export function reopenSlots(tickets, nowMs, { per_hour: perHour, max_open: maxOpen }, field = 'conflict_reopened_at') {
  let lastHour = 0;
  let open = 0;
  for (const t of tickets) {
    const age = nowMs - Date.parse(t[field] ?? '');
    if (!(age < OPEN_COUNTS_MS)) continue; // never reopened for a conflict, or long ago
    if (age < HOUR_MS) lastHour++;
    if (WORKING.has(t.status)) open++;
  }
  return Math.max(0, Math.min(perHour - lastHour, maxOpen - open));
}
