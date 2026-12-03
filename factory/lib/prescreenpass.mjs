// Merge plan 5.7: the pre-screen passes (ticket id → the branch commit that passed) are kept in
// `state/prescreen-pass.json`, so a dispatcher restart or reload does not throw them away. Without this every
// reload sent the trains back to single tickets until the light filter had run again. A saved pass is only
// trusted while the ticket's branch is still at that commit (`Dispatcher.passedPrescreen` compares them).
import fs from 'node:fs';
import path from 'node:path';
import { listEntities } from './store.mjs';

const file = (ctx) => path.join(ctx.stateDir, 'prescreen-pass.json');

function read(ctx) {
  let saved;
  try { saved = JSON.parse(fs.readFileSync(file(ctx), 'utf8')); } catch { return []; }
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return [];
  const done = new Set(listEntities(ctx, 'tickets').filter((t) => t.status === 'done').map((t) => t.id));
  // An entry is the branch commit that passed, or {sha, main, files, depends} when what it was earned on is known.
  return Object.entries(saved).map(([id, v]) => [id, typeof v === 'string' ? { sha: v } : v])
    .filter(([id, v]) => done.has(id) && SHA.test(v?.sha ?? ''));
}
const SHA = /^[0-9a-f]{40}$/;

/**
 * The saved passes of tickets that are still finished (`done`). A missing, unreadable or malformed file is an empty set:
 * the passes are then simply earned again by the light filter.
 * @returns {Map<string, string>}
 */
export function loadPrescreenPass(ctx) {
  return new Map(read(ctx).map(([id, v]) => [id, v.sha]));
}

/** What each saved pass was earned on (`lib/passcheck.mjs`), for those that recorded it. */
export function loadPassMeta(ctx) {
  return new Map(read(ctx).filter(([, v]) => SHA.test(v.main ?? '') && Array.isArray(v.files)));
}

/** Write the passes next to the other state; a failure to write is not fatal (the passes are only a saving). */
export function savePrescreenPass(ctx, passes, meta = new Map()) {
  try {
    const target = file(ctx);
    const tmp = `${target}.${process.pid}.tmp`;
    const out = [...passes].map(([id, sha]) => [id, meta.get(id)?.sha === sha ? meta.get(id) : sha]);
    fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(out)));
    fs.renameSync(tmp, target);
  } catch { /* keep going without the saved copy */ }
}
