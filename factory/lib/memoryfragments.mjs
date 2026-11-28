// Per-ticket agent-memory fragments (T-1616).
//
// Workers never edit .claude/agent-memory/<role>/MEMORY.md on a ticket branch: every ticket of a
// role would touch the same file and collide in the merge train. They write
// .claude/agent-memory/<role>/fragments/<ticket>.md instead (unique per ticket, so never a
// conflict). The weekly garden pass runs `factory memory consolidate` on main, which folds the
// fragments into MEMORY.md and deletes them.
import fs from 'node:fs';
import path from 'node:path';

const MEMORY_RE = /^\.claude\/agent-memory\/([^/]+)\/MEMORY\.md$/;
export const FRAGMENT_LINE_LIMIT = 30;
export const ROLE_LINE_LIMIT = 60;

/** The block reason when a ticket worker targets a shared MEMORY.md, else null. rel is repo-relative, posix. */
export function sharedMemoryWriteReason(rel, ticket) {
  const m = MEMORY_RE.exec(rel.split(path.sep).join('/'));
  if (!m || !ticket) return null;
  return `do not edit ${rel} on a ticket branch: every ticket of the role collides on it in the merge train. `
    + `Write .claude/agent-memory/${m[1]}/fragments/${ticket}.md instead; the garden pass consolidates fragments into MEMORY.md on main.`;
}

/**
 * Fold every fragment into its role's MEMORY.md (append under a dated heading), delete the
 * fragments. Never trims silently: roles that end over the limit are reported so the gardener
 * compresses them.
 * @param {string} root repo root (main checkout)
 * @param {{date?: string, dryRun?: boolean}} [opts]
 * @returns {{role: string, fragments: string[], lines: number, overLimit: boolean}[]}
 */
export function consolidateFragments(root, opts = {}) {
  const base = path.join(root, '.claude', 'agent-memory');
  const date = opts.date || new Date().toISOString().slice(0, 10);
  const out = [];
  let roles = [];
  try { roles = fs.readdirSync(base); } catch { return out; }
  for (const role of roles.sort()) {
    const fdir = path.join(base, role, 'fragments');
    let files = [];
    try { files = fs.readdirSync(fdir).filter((n) => n.endsWith('.md')).sort(); } catch { continue; }
    if (!files.length) continue;
    const memFile = path.join(base, role, 'MEMORY.md');
    let mem = '';
    try { mem = fs.readFileSync(memFile, 'utf8'); } catch { /* new role file */ }
    let add = '';
    for (const n of files) {
      const body = fs.readFileSync(path.join(fdir, n), 'utf8').trim();
      if (body) add += `\n## ${n.replace(/\.md$/, '')} (${date})\n${body}\n`;
    }
    const next = mem.replace(/\n*$/, '\n') + add;
    const lines = next.replace(/\n$/, '').split('\n').length;
    if (!opts.dryRun) {
      fs.writeFileSync(memFile, next);
      for (const n of files) fs.rmSync(path.join(fdir, n));
      try { fs.rmdirSync(fdir); } catch { /* not empty */ }
    }
    out.push({ role, fragments: files, lines, overLimit: lines > ROLE_LINE_LIMIT });
  }
  return out;
}
