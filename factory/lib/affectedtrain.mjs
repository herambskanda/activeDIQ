// Which finished tickets one partial gate should take (ADR-0012 amendment A1). A train pays while its tickets affect the
// same things: measured over 98 merges, one ticket needs a median 9 % of the Go test work, two 61 %, five 92 %. So a
// ticket joins only when the train grows by little compared with gating it alone, and a train is capped by the time it
// is estimated to take. A train that is already expensive takes whatever it covers anyway.

const ADD_AT_MOST_MINUTES = 3; // a ticket that adds this little always pays
const SHARE = 0.5; // otherwise it must cost at most this part of a gate of its own

/**
 * The largest train now: `max` while 85 % or more of the recent gate verdicts passed, half of it from 60 %, else 2.
 * (The pass-rate steps of lib/trainsize.mjs, but never down to 2 at once: with affected sets, small trains of dear
 * tickets cost the most, and a refusal is usually pinned on one ticket without halving.)
 * @param {boolean[]} history recent verdicts
 */
export function trainCap(max, history) {
  if (max <= 2 || history.length < 10) return Math.min(max, Math.max(2, Math.ceil(max / 2)));
  const rate = history.filter(Boolean).length / history.length;
  return rate >= 0.85 ? max : rate >= 0.6 ? Math.max(2, Math.ceil(max / 2)) : Math.min(2, max);
}

/**
 * @param {{id: string, changes: object[]}[]} candidates in queue order; the first one always goes
 * @param {(changes: object[]) => {minutes: {total: number}, full: boolean}} planFor
 * @param {{maxTickets: number, maxMinutes: number}} limits
 * @returns {{ids: string[], minutes: number, full: boolean, left: {id: string, adds: number, alone: number}[]}}
 */
export function formTrain(candidates, planFor, { maxTickets, maxMinutes }) {
  const [front, ...rest] = candidates;
  if (!front) return { ids: [], minutes: 0, full: false, left: [] };
  const ids = [front.id];
  let changes = front.changes;
  let plan = planFor(changes);
  const left = [];
  for (const c of rest) {
    if (ids.length >= maxTickets) break;
    const union = [...changes, ...c.changes];
    const together = planFor(union);
    const alone = planFor(c.changes).minutes.total;
    const adds = together.minutes.total - plan.minutes.total;
    if (adds <= Math.max(ADD_AT_MOST_MINUTES, SHARE * alone) && together.minutes.total <= Math.max(maxMinutes, plan.minutes.total)) {
      ids.push(c.id);
      changes = union;
      plan = together;
    } else left.push({ id: c.id, adds: Math.round(adds), alone: Math.round(alone) });
  }
  return { ids, minutes: plan.minutes.total, full: plan.full, left };
}
