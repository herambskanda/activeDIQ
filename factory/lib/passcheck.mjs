// Is a pre-screen pass still good? A pass says the ticket worked on one `main`. With `pre_merge.prescreen_recheck` set it
// is checked again once `main` changes something the ticket depends on: the packages the pre-screen listed (the light
// filter prints one `light-depends <scope> <directories…>` line per scope: `affected` = everything the tested packages
// import, `changed` = only what the ticket's own changed packages import), the directories the ticket itself changes, the
// website when the ticket touches it, and the files every build reads. This decides only whether the cheap screen runs
// again; the full gate still judges every ticket on the exact tree that lands.
const UNREAD = /^(?:knowledge|\.claude|garage|factory)\/|\.md$/;
const GLOBAL = /^(?:go\.(?:mod|sum)|Makefile|tools\/ci\/.*|(?:.*\/)?[^/]*\.mk)$/;
const dirOf = (f) => f.slice(0, Math.max(0, f.lastIndexOf('/')));

/**
 * The directories the pre-screen said the ticket depends on, or null when it did not say (or said everything).
 * @param {string} log
 * @param {string} scope `affected` or `changed`
 * @returns {string[]|null}
 */
export function parseDepends(log, scope) {
  const hit = new RegExp(`^light-depends ${scope}(?: (.*))?$`, 'm').exec(log);
  if (!hit) return null;
  const dirs = (hit[1] ?? '').split(/\s+/).filter(Boolean);
  return dirs.includes('ALL') ? null : dirs;
}

/**
 * The first changed path of `main` that voids a pass, or null.
 * @param {string[]} changed paths `main` changed since the pass
 * @param {{files: string[], depends: string[]|null}} pass the ticket's changed files and its dependencies; null = unknown,
 *   so any change a build can read voids it
 * @returns {string|null}
 */
export function passBroken(changed, { files, depends }) {
  const read = changed.filter((f) => !UNREAD.test(f));
  if (!read.length) return null;
  if (!depends) return read[0];
  const dirs = new Set([...depends, ...files.map(dirOf).filter(Boolean)]);
  const web = files.some((f) => f.startsWith('web/'));
  return read.find((f) => GLOBAL.test(f) || files.includes(f) || dirs.has(dirOf(f)) || (web && f.startsWith('web/'))
    || depends.some((d) => f.startsWith(`${d}/testdata/`))) ?? null;
}
