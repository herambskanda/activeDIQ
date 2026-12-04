// What the affected-only gate remembers between runs (ADR-0012 amendment A1), in `state/affected-gate.json`:
// `fallback` (set: every merge runs the full command again, until the full run of `main` is green), `green` (the last
// full run of `main` that showed nothing new, with the findings accepted on it), `noVerdict` (full runs in a row that
// ended without a result), `noVerdictAt` (when the last of those ended) and `unverifiedSince` (the first `main` commit
// seen that no full run covers).
import fs from 'node:fs';
import path from 'node:path';

export const affectedFile = (ctx) => path.join(ctx.stateDir, 'affected-gate.json');
export const learnedFile = (ctx) => path.join(ctx.stateDir, 'affected-reads.json');

const EMPTY = Object.freeze({ fallback: null, green: null, noVerdict: 0, noVerdictAt: null, unverifiedSince: null });

/** The saved state. A file that is there but cannot be read means the safety net is unknown: full gate. */
export function readAffectedState(ctx) {
  let text;
  try { text = fs.readFileSync(affectedFile(ctx), 'utf8'); } catch (err) {
    if (err.code === 'ENOENT') return { ...EMPTY };
    return { ...EMPTY, fallback: { reason: `${affectedFile(ctx)} cannot be read (${err.code})` } };
  }
  try { return { ...EMPTY, ...JSON.parse(text) }; } catch {
    return { ...EMPTY, fallback: { reason: `${affectedFile(ctx)} is not valid JSON` } };
  }
}

export function writeAffectedState(ctx, state) {
  const file = affectedFile(ctx);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, `${JSON.stringify(state, null, 1)}\n`);
  fs.renameSync(tmp, file);
}

export function updateAffectedState(ctx, change) {
  const state = readAffectedState(ctx);
  change(state);
  writeAffectedState(ctx, state);
  return state;
}

/** `{package directory: [paths its tests were seen to open]}`, recorded by full runs of `main`. */
export function readLearned(ctx) {
  try { return JSON.parse(fs.readFileSync(learnedFile(ctx), 'utf8')); } catch { return {}; }
}
