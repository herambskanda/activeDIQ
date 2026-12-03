// Merge plan 5.7: the pre-screen passes (ticket id → the branch commit that passed) are kept in
// `state/prescreen-pass.json`, so a dispatcher restart or reload does not throw them away. Without this every
// reload sent the trains back to single tickets until the light filter had run again. A saved pass is only
// trusted while the ticket's branch is still at that commit (`Dispatcher.passedPrescreen` compares them).
import fs from 'node:fs';
import path from 'node:path';
import { listEntities } from './store.mjs';

const file = (ctx) => path.join(ctx.stateDir, 'prescreen-pass.json');

/**
 * The saved passes of tickets that are still finished (`done`). A missing, unreadable or malformed file is an empty set:
 * the passes are then simply earned again by the light filter.
 * @returns {Map<string, string>}
 */
export function loadPrescreenPass(ctx) {
  const out = new Map();
  let saved;
  try { saved = JSON.parse(fs.readFileSync(file(ctx), 'utf8')); } catch { return out; }
  if (!saved || typeof saved !== 'object' || Array.isArray(saved)) return out;
  const done = new Set(listEntities(ctx, 'tickets').filter((t) => t.status === 'done').map((t) => t.id));
  for (const [id, sha] of Object.entries(saved)) {
    if (done.has(id) && typeof sha === 'string' && /^[0-9a-f]{40}$/.test(sha)) out.set(id, sha);
  }
  return out;
}

/** Write the passes next to the other state; a failure to write is not fatal (the passes are only a saving). */
export function savePrescreenPass(ctx, passes) {
  try {
    const target = file(ctx);
    const tmp = `${target}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(passes)));
    fs.renameSync(tmp, target);
  } catch { /* keep going without the saved copy */ }
}
