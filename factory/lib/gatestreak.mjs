// How many gate runs in a row ended with no verdict, kept in `state/gate-no-verdict.json` so a dispatcher restart does
// not start the count again. The streak is about the kind of error on one `main` commit, not about which tickets were in
// the train: the train changes every run, so a streak keyed by ticket ids never got past one. It ends when the error
// class or `main` changes, and when any run reaches a verdict.
import path from 'node:path';
import { readJson, writeJsonAtomic } from './store.mjs';

export const NO_VERDICT_ESCALATE_AT = 3; // runs in a row with no verdict before the CEO is told
const file = (ctx) => path.join(ctx.stateDir, 'gate-no-verdict.json');
const memory = new Map(); // state dir → the streak, only while the file cannot be written

/**
 * What kind of error this is, without the parts that differ run to run (log paths, ids, numbers, commits).
 * @param {unknown} err
 */
export function errorClass(err) {
  return String(err?.message ?? err).split(/\. Logs: |; the gate cannot pass/)[0]
    .replace(/\/\S+/g, '<path>').replace(/\b[0-9a-f]{7,40}\b/g, '<sha>').replace(/\d+/g, 'N').slice(0, 160);
}

function load(ctx) {
  let saved = null;
  try { saved = readJson(file(ctx)); } catch { saved = null; }
  if (!saved) saved = memory.get(ctx.stateDir) ?? null;
  const ok = saved && typeof saved.class === 'string' && typeof saved.main === 'string' && Number.isInteger(saved.count) && saved.count > 0;
  return ok ? { class: saved.class, main: saved.main, count: saved.count, escalated: saved.escalated === true } : null;
}

function save(ctx, streak) {
  try {
    writeJsonAtomic(file(ctx), streak);
    memory.delete(ctx.stateDir);
  } catch {
    if (streak) memory.set(ctx.stateDir, streak); else memory.delete(ctx.stateDir); // still counts while this dispatcher lives
  }
}

/**
 * Count one more run with no verdict.
 * @returns {{count: number, escalate: boolean}} `escalate` is true once per streak, at the third run
 */
export function noteNoVerdict(ctx, err, main) {
  const cls = errorClass(err);
  const before = load(ctx);
  const same = before && before.class === cls && before.main === String(main);
  const streak = { class: cls, main: String(main), count: same ? before.count + 1 : 1, escalated: same ? before.escalated : false };
  const escalate = streak.count >= NO_VERDICT_ESCALATE_AT && !streak.escalated;
  if (escalate) streak.escalated = true;
  save(ctx, streak);
  return { count: streak.count, escalate };
}

/** A run reached a verdict (pass or refusal): the gate works, so the streak is over. */
export function clearNoVerdict(ctx) {
  if (load(ctx)) save(ctx, null);
}
