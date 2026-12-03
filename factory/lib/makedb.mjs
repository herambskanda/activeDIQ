// What `make -p` says about the targets (used by the gate's skipped-jobs check and by the affected-only planner).

/**
 * `make -p` output as target -> {deps, recipe}. Order-only prerequisites count: make skips on those too.
 * @param {string} text
 * @returns {Map<string, {deps: string[], recipe: string[]}>}
 */
export function parseMakeDatabase(text) {
  const out = new Map();
  let inFiles = false;
  let skip = false;
  let current = null;
  for (const line of text.split('\n')) {
    if (line === '# Files') { inFiles = true; continue; }
    if (!inFiles) continue;
    if (line.startsWith('# files hash-table stats')) break;
    if (line === '') { current = null; skip = false; continue; }
    if (line === '# Not a target:') { skip = true; continue; }
    if (line.startsWith('\t')) { current?.recipe.push(line.slice(1)); continue; }
    if (line.startsWith('#') || current || skip) continue;
    const m = /^([^\s:=#][^:=]*?)::?(?!=)(.*)$/.exec(line);
    if (!m || m[2].includes('=')) continue;
    const entry = out.get(m[1]) ?? { deps: [], recipe: [] };
    entry.deps.push(...m[2].split(/\s+/).filter((d) => d && d !== '|'));
    out.set(m[1], entry);
    current = entry;
  }
  return out;
}
