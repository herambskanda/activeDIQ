// What the tests were seen to open. The full run of `main` records every test binary's file reads (Go's own test log,
// asked for by factory/bin/test-reads-exec); whatever a package read that the affected-only planner would not have
// connected to it is kept in `state/affected-reads.json`, and from then on a change there runs that package's tests.
// This can only add tests. Reads of subprocesses a test starts are not seen.
import fs from 'node:fs';
import path from 'node:path';
import { appendEvent } from './store.mjs';
import { affectedTests, readTree } from './affected.mjs';
import { learnedFile, readLearned } from './affectedstate.mjs';

const posix = path.posix;
// A package seen reading more than this many files nothing connects it to reads the repository: any change counts.
const MANY = 50;

/** `{package directory: Set<repository file>}` from the logs in `readsDir`, one `<n>.reads` per test binary. */
export function parseReadLogs(readsDir, repo) {
  const root = fs.realpathSync(repo);
  const out = new Map();
  let names = [];
  try { names = fs.readdirSync(readsDir); } catch { return out; }
  for (const name of names) {
    const lines = fs.readFileSync(path.join(readsDir, name), 'utf8').split('\n');
    const start = /^# cwd (.+)$/.exec(lines[0])?.[1];
    if (!start || !(start === root || start.startsWith(`${root}/`))) continue;
    const pkg = path.relative(root, start);
    const seen = out.get(pkg) ?? out.set(pkg, new Set()).get(pkg);
    let cwd = start;
    for (const line of lines.slice(1)) {
      const m = /^(open|stat|chdir) (.+)$/.exec(line);
      if (!m) continue;
      const full = path.resolve(cwd, m[2]);
      if (m[1] === 'chdir') { cwd = full; continue; }
      if (m[1] === 'open' && full.startsWith(`${root}/`)) seen.add(path.relative(root, full));
    }
  }
  return out;
}

/** The reads of each package that no change to those files would have selected it for. */
export function unknownReads(tree, observed, learned = {}) {
  const tracked = new Set(tree.allFiles);
  const out = {};
  const selects = new Map(); // file → what changing it selects
  for (const [pkg, files] of observed) {
    for (const f of files) {
      if (!tracked.has(f) || f.startsWith(`${pkg}/`) || /(^|\/)(go\.(mod|sum)|Makefile)$|\.mk$|^tools\/ci\//.test(f)) continue;
      if (!selects.has(f)) {
        const t = affectedTests({ packages: tree.packages, changes: [{ status: 'M', path: f }], read: tree.read, index: tree.index, inputs: tree.inputs, learned });
        selects.set(f, { all: new Set(t.built), only: t.only, orphan: t.orphans.length > 0 });
      }
      const s = selects.get(f);
      if (!s.orphan && !s.all.has(pkg) && !s.only.has(pkg)) (out[pkg] ??= []).push(f);
    }
  }
  return out;
}

/** After a full run: replace what is known to be missed with what this run saw. Returns the lines that are new. */
export async function learnReads(ctx, repo, readsDir) {
  const observed = parseReadLogs(readsDir, repo);
  if (!observed.size) return [];
  const tree = await readTree(repo);
  const { inputsFor } = await import('./affected.mjs');
  tree.inputs = inputsFor(tree.packages, tree.read, tree.index);
  const missed = unknownReads(tree, observed);
  const before = readLearned(ctx);
  const fresh = Object.entries(missed).filter(([p]) => !before[p]?.includes('*'))
    .flatMap(([p, files]) => files.filter((f) => !before[p]?.includes(f)).map((f) => `${p} reads ${f}`));
  // A package that did not run this time (the run was of fewer packages) keeps what it had.
  const next = { ...before };
  for (const pkg of observed.keys()) {
    const files = [...new Set((missed[pkg] ?? []).map((f) => posix.normalize(f)))].sort();
    if (files.length) next[pkg] = files.length > MANY ? ['*'] : files; else delete next[pkg];
  }
  const file = learnedFile(ctx);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(`${file}.tmp`, `${JSON.stringify(next, null, 1)}\n`);
  fs.renameSync(`${file}.tmp`, file);
  if (fresh.length) appendEvent(ctx, { actor: 'dispatcher', kind: 'dispatcher', text: `affected-only gate: the full run saw ${fresh.length} test read(s) the planner did not know and records them: ${fresh.slice(0, 5).join('; ')}${fresh.length > 5 ? '; …' : ''}` });
  return fresh;
}
