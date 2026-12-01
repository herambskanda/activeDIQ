// Culprit finder for a refused merge train (merge plan step 4.1).
//
// A train of N tickets was gated together and the gate refused it with findings that `main` does not
// have. Instead of halving the train and gating both halves (slow when many tickets fail), map each new
// finding to the one ticket that changed the file or Go package it names, drop that ticket and gate the
// rest once. The rule is deliberately strict: a finding is blamed on a ticket only when exactly one member
// of the train touched the file (or the package directory) the finding names. Anything else (a finding that
// names no file, or a file two members touched, or a failing package no member touched) means "cannot
// tell": the caller falls back to halving, which always finds the culprit. A wrong blame therefore costs
// at most one extra run; it never merges anything untested, because the kept tickets are gated again.
//
// Two grades of blame. A finding at a file or directory one member changed (a lint, architecture or
// static rule) is CERTAIN: that ticket is refused at once. A failing Go package or test is only LIKELY: the
// member that changed the package may not be the one that broke it (the other may have changed an API it
// uses), so that ticket is gated alone afterwards and gets its own verdict. An innocent ticket never takes
// a strike from a guess.
//
// Step 2a adds three things, each of which only ever costs an extra run when wrong (the kept tickets are always
// gated again in full, and nothing is merged by the plan itself):
//  - located findings: `fitness-X: warning: pkg: <root>/path:l:c: msg`, a compiler line `path: msg` and a detail line
//    that names another file (`callers_test.go: ../../../internal/x/y.go:188:28: msg`) name the file they point at;
//  - a failing Go package whose own output (the lines the gate log prints before its `FAIL <pkg>` line) names a file
//    that exactly one member changed is that member's (certain); a failing package nobody changed is "explained"
//    (not a reason to give up) when it is, or names, the package of a file already blamed;
//  - an interaction: the same declaration added twice by two members (`already declared at`, `redeclared`) is nobody's
//    own fault; the LATER member in queue order is sent back without a strike and the rest is gated again once.
// Findings that cannot be placed no longer veto a plan that has a certain culprit or an interaction: the culprit is
// dropped anyway and the others are gated again once; if the unplaced findings are real they come back in that run
// and the train is halved then. Without any certain culprit they still veto (halve) as before.

const MODULE = 'github.com/skenzeriq/activediq/';
const AGGREGATE = /^FAILED [\w.-]+$/; // `make` target roll-ups, a consequence of the specific findings
const PKG_FAIL = /^FAIL (\S+\/\S+)$/; // `go test` package roll-up: FAIL github.com/.../internal/foo
const TEST_FAIL = /^FAIL \S/; // FAIL TestName, FAIL lock stuck…: explained by a package roll-up when one exists
const LOCATED = /^((?:[\w.@+-]+\/)*[\w.@+-]+)(?::\d+)?: /; // path[:line]: message   (file or directory)
const RULE_AT = /^((?:[\w.@+-]+\/)+[\w.@+-]+\.\w+) [A-Z][\w-]* \[[^\]]*\]: /; // lab/e2e/x.sh FF-KEY-3 [rule]: message
const TEST_AT = /^\.\/((?:[\w.@+-]+\/)*[\w.@+-]+) Test\w+/; // ./internal/compose/server TestName FF-KEY-3 [test-failed]
const FITNESS_WARN = /^fitness-[\w-]+: warning: \S+: (?:<root>\/)?((?:[\w.@+-]+\/)*[\w.@+-]+\.\w+):\d+(?::\d+)?: (\S.*)$/; // fitness-objectid: warning: <pkg>: <root>/path:98:17: message
const DETAIL_AT = /^[\w.@+-]+: (?:\.\.?\/)+((?:[\w.@+-]+\/)*[\w.@+-]+\.\w+):\d+(?::\d+)?: \S/; // callers_test.go: ../../../internal/x/y.go:188:28: message
const TEST_BASENAME = /^[\w.-]+_test\.go: /; // check_test.go: want no violations; got:   (a test's own line: it names no directory)
const CLASH = /^(.*?)\s+(?:already declared at|redeclared in this block)/; // method Admin.X already declared at path:81:17
const SUFFIX = /\s{2}\((?:\d+ times|\d+ more than the \d+ on [^)]*)\)$/; // "  (3 times)" added by the gate

/** @param {string} line one finding line as the gate prints it @returns {string} */
export function bareFinding(line) {
  return line.replace(SUFFIX, '').trim();
}

/**
 * What a finding names.
 * @param {string} raw
 * @returns {{kind: 'aggregate'|'package'|'test'|'path'|'detail'|'other', path?: string, clash?: string}}
 *   `clash` is the declaration a compiler reports as declared twice; `detail` is a test's own line with no directory
 */
export function classifyFinding(raw) {
  const f = bareFinding(raw).replace(/^<root>\//, '');
  if (AGGREGATE.test(f)) return { kind: 'aggregate' };
  const pkg = PKG_FAIL.exec(f);
  if (pkg) return { kind: 'package', path: pkg[1].startsWith(MODULE) ? pkg[1].slice(MODULE.length) : pkg[1] };
  if (TEST_FAIL.test(f)) return { kind: 'test' };
  const warn = FITNESS_WARN.exec(f);
  if (warn) return withClash({ kind: 'path', path: warn[1] }, warn[2]);
  const detailAt = DETAIL_AT.exec(f);
  if (detailAt) return { kind: 'path', path: detailAt[1] }; // `../` climbs to the repository root from a package three levels down; a wrong guess names no member file
  if (TEST_BASENAME.test(f)) return { kind: 'detail' };
  const rule = RULE_AT.exec(f);
  if (rule) return { kind: 'path', path: rule[1] };
  const test = TEST_AT.exec(f);
  if (test) return { kind: 'package', path: test[1] };
  const at = LOCATED.exec(f);
  if (at && (at[1].includes('/') || /\.\w+$/.test(at[1]))) return withClash({ kind: 'path', path: at[1] }, f.slice(at[0].length));
  return { kind: 'other' };
}

function withClash(found, message) {
  const m = CLASH.exec(message);
  return m ? { ...found, clash: m[1].replace(/^(?:method|func|type|var|const)\s+/, '') } : found;
}

const dirOf = (file) => file.slice(0, Math.max(0, file.lastIndexOf('/')));

/**
 * What each failing Go package printed: the lines before its `FAIL<TAB>pkg` line in a `go test` log, back to the
 * previous package result or command line. The gate's findings are one line each and lose this context.
 * @param {string[]} texts gate logs
 * @returns {Map<string, string[]>} package path (module prefix removed) -> its output lines
 */
export function packageDetails(texts) {
  const out = new Map();
  for (const text of texts) {
    let buf = [];
    for (const raw of text.split('\n')) {
      const line = raw.replace(/\r$/, '');
      const res = /^(ok|FAIL|\?)\s+(\S+)(?:\s|$)/.exec(line);
      if (res && line.includes('\t')) {
        if (res[1] === 'FAIL') {
          const pkg = res[2].startsWith(MODULE) ? res[2].slice(MODULE.length) : res[2];
          out.set(pkg, [...(out.get(pkg) ?? []), ...buf]);
        }
        buf = [];
      } else if (/^(?:go (?:test|run|vet|build)\b|make(?:\[\d+\])?[: ])/.test(line)) buf = [];
      else { buf.push(line); if (buf.length > 200) buf.shift(); }
    }
  }
  return out;
}

/** Files some member changed that `lines` name (relative to the repository, to `pkgDir`, or under any absolute prefix). */
function namedFiles(lines, pkgDir, members) {
  const changed = new Set(members.flatMap((m) => m.files));
  const found = new Set();
  for (const line of lines) {
    for (const m of line.matchAll(/[\w@.+~/<>-]+\.[A-Za-z]\w*(?=:\d|\b)/g)) {
      const tok = m[0].replace(/^<root>\//, '').replace(/^(?:\.\.?\/)+/, '');
      const cands = [tok, ...(tok.includes('/') ? [] : [`${pkgDir}/${tok}`])];
      for (const c of cands) {
        if (changed.has(c)) found.add(c);
        else for (const f of changed) if (tok.endsWith(`/${f}`)) found.add(f);
      }
    }
  }
  return found;
}

/** The members whose changed files are `path` itself or lie under the directory `path`. */
function ownersOf(path, members) {
  return members.filter((m) => m.files.some((f) => f === path || f.startsWith(`${path}/`)));
}

/**
 * Blame each new finding on the one train member that changed what it names.
 * @param {string[]} findings the gate's new-finding lines
 * @param {{id: string, files: string[]}[]} members every ticket of the refused train, in queue order, with the
 *   repo-relative files its branch changes against `main`
 * @param {Map<string, string[]>} [details] what each failing package printed (`packageDetails`)
 * @returns {{certain: Map<string, string[]>, likely: Map<string, string[]>, interaction: Map<string, {with: string[], file: string, ident: string}>,
 *   unmapped: string[], ignored: number, explained: number}}
 *   `certain` / `likely`: ticket id -> its findings. `interaction`: ticket id (the later of the members that both
 *   changed the file) -> the clash. `unmapped` are the findings nobody can be blamed for.
 */
export function blameFindings(findings, members, details = new Map()) {
  const kinds = findings.map((raw) => ({ raw: bareFinding(raw), ...classifyFinding(raw) }));
  const hasPackage = kinds.some((k) => k.kind === 'package');
  const certain = new Map();
  const likely = new Map();
  const interaction = new Map();
  const unmapped = [];
  const culpritFiles = new Set();
  let ignored = 0;
  let explained = 0;
  const add = (map, id, f) => map.set(id, [...(map.get(id) ?? []), f]);
  const packages = [];
  const strays = [];
  for (const k of kinds) {
    if (k.kind === 'aggregate' || (k.kind === 'test' && hasPackage)) { ignored += 1; continue; }
    if (k.kind === 'package') { packages.push(k); continue; }
    if (k.kind === 'detail') { strays.push(k); continue; }
    const owners = k.kind === 'path' ? ownersOf(k.path, members) : [];
    if (k.clash && owners.length >= 2) {
      const later = owners.at(-1);
      const prev = interaction.get(later.id);
      interaction.set(later.id, { with: [...new Set([...(prev?.with ?? []), ...owners.slice(0, -1).map((o) => o.id)])], file: k.path, ident: k.clash });
      culpritFiles.add(k.path);
      continue;
    }
    if (owners.length !== 1) { unmapped.push(k.raw); continue; }
    add(certain, owners[0].id, k.raw);
    culpritFiles.add(k.path);
  }
  // A failing package: its own output may name a file one member changed (certain) ...
  const rest = [];
  for (const k of packages) {
    const named = namedFiles(details.get(k.path) ?? [], k.path, members);
    const byOne = new Set([...named].map((f) => ownersOf(f, members)).filter((o) => o.length === 1).map((o) => o[0].id));
    const pkgOwners = ownersOf(k.path, members);
    if (byOne.size === 1 && pkgOwners.every((o) => byOne.has(o.id))) {
      add(certain, [...byOne][0], k.raw);
      for (const f of named) culpritFiles.add(f);
    } else rest.push({ ...k, named });
  }
  // ... else the member that changed the package is a likely culprit, or a package nobody changed is explained by a blamed file.
  const strayPackage = [];
  for (const k of rest) {
    const owners = ownersOf(k.path, members);
    if (owners.length === 1) { add(likely, owners[0].id, k.raw); continue; }
    const culpritDirs = new Set([...culpritFiles].map(dirOf));
    if (culpritFiles.size && (culpritDirs.has(k.path) || [...k.named].some((f) => culpritFiles.has(f) || culpritDirs.has(dirOf(f))))) { explained += 1; continue; }
    unmapped.push(k.raw);
    strayPackage.push(k);
  }
  for (const k of strays) { if (hasPackage && !strayPackage.length) ignored += 1; else unmapped.push(k.raw); }
  for (const id of [...certain.keys(), ...interaction.keys()]) likely.delete(id); // a ticket with a certain finding is simply refused
  for (const id of certain.keys()) interaction.delete(id); // refused with a strike already: no second route
  return { certain, likely, interaction, unmapped, ignored, explained };
}

/**
 * The plan for a refused train, or null to halve it.
 * @param {string[]} findings
 * @param {{id: string, files: string[]}[]} members in queue order
 * @param {Map<string, string[]>} [details] `packageDetails` of the gate logs
 * @returns {null | {drop: Map<string, string[]>, suspect: Map<string, string[]>, interaction: Map<string, {with: string[], file: string, ident: string}>,
 *   keep: string[], ignored: number, explained: number, residual: string[]}}
 *   `drop`: refuse these now (certain). `interaction`: send back without a strike. `suspect`: gate each alone
 *   afterwards (likely). `keep`: gate together again. `residual`: findings nobody could be blamed for; they are only
 *   tolerated when a certain culprit or an interaction is dropped, because the kept tickets are gated again in full.
 */
export function planDrop(findings, members, details = new Map()) {
  if (members.length < 2 || !findings.length) return null;
  const { certain, likely, interaction, unmapped, ignored, explained } = blameFindings(findings, members, details);
  const dropped = certain.size + interaction.size;
  if (!dropped && (!likely.size || unmapped.length)) return null;
  const out = new Set([...certain.keys(), ...interaction.keys(), ...likely.keys()]);
  return { drop: certain, suspect: likely, interaction, keep: members.map((m) => m.id).filter((id) => !out.has(id)), ignored, explained, residual: unmapped };
}
