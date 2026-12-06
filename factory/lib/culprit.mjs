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
// A failing make target whose inputs are known (`pre_merge.culprit_target_scopes`) is also placed by what it reads
// (`scopeTriage`): the one member that changed such a path is a likely culprit, and when no member changed one, the
// failure is nobody's: no strike and no halving.
// Findings that cannot be placed no longer veto a plan that has a certain culprit or an interaction: the culprit is
// dropped anyway and the others are gated again once; if the unplaced findings are real they come back in that run
// and the train is halved then. Without any certain culprit they still veto (halve) as before.

const MODULE = 'github.com/skenzeriq/activediq/';
// `make` target roll-ups, a consequence of the specific findings. With `: <last line>` it is the stand-in of a red job
// that printed nothing recognised (T-1495): it tells the ratchet a failure changed, and blames nobody by itself.
const AGGREGATE = /^FAILED [\w.-]+(?:: .*)?$/;
const FAILED_LINE = /^FAILED ([\w.-]+)(?:: .*)?$/; // the target of either form
const PKG_FAIL = /^FAIL (\S+\/\S+)$/; // `go test` package roll-up: FAIL github.com/.../internal/foo
const TEST_FAIL = /^FAIL \S/; // FAIL TestName, FAIL lock stuck…: explained by a package roll-up when one exists
const LOCATED = /^((?:[\w.@+-]+\/)*[\w.@+-]+)(?::\d+)?: /; // path[:line]: message   (file or directory)
const RULE_AT = /^((?:[\w.@+-]+\/)+[\w.@+-]+\.\w+) [A-Z][\w-]* \[[^\]]*\]: /; // lab/e2e/x.sh FF-KEY-3 [rule]: message
const TEST_AT = /^\.\/((?:[\w.@+-]+\/)*[\w.@+-]+) Test\w+/; // ./internal/compose/server TestName FF-KEY-3 [test-failed]
const FITNESS_WARN = /^fitness-[\w-]+: warning: \S+: (?:<root>\/)?((?:[\w.@+-]+\/)*[\w.@+-]+\.\w+):\d+(?::\d+)?: (\S.*)$/; // fitness-objectid: warning: <pkg>: <root>/path:98:17: message
const DETAIL_AT = /^[\w.@+-]+: (?:\.\.?\/)+((?:[\w.@+-]+\/)*[\w.@+-]+\.\w+):\d+(?::\d+)?: \S/; // callers_test.go: ../../../internal/x/y.go:188:28: message
const TEST_BASENAME = /^[\w.-]+_test\.go: /; // check_test.go: want no violations; got:   (a test's own line: it names no directory)
const CLASH = /^(.*?)\s+(?:already declared at|redeclared in this block)/; // method Admin.X already declared at path:81:17
const MAX_LINE = 2000; // a longer line is a dump, not a finding: never run the located-line patterns over it (they are quadratic)
// What breaks other people's builds or is written by a tool: a finding that names only these never proves WHO broke it
// (a `go.mod: F2 ... go build fails` header is caused by whatever broke the build).
const SHARED_FILE = /^(?:(?:.*\/)?go\.(?:mod|sum|work(?:\.sum)?)|(?:.*\/)?Makefile|(?:.*\/)?[^/]*\.mk|(?:.*\/)?package-lock\.json|tools\/ci(?:\/.*)?|knowledge(?:\/.*)?|.*\.gen\.[\w.]+|.*\.gen|.*\.pb\.go|.*_grpc\.pb\.go|api\/.*bundle.*)$/;
export const isSharedFile = (f) => SHARED_FILE.test(f);
// A compile error that another member's change (a removed or renamed symbol, a changed signature) can cause in a file this member merely uses.
const SOFT_ERROR = /\b(?:undefined: |cannot use |has no field or method|not enough arguments|too many arguments|undeclared name)/;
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
  if (raw.length > MAX_LINE) return { kind: 'other' };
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
  if (m) return { ...found, clash: m[1].replace(/^(?:method|func|type|var|const)\s+/, '') };
  return SOFT_ERROR.test(message) ? { ...found, soft: true } : found;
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

/**
 * Files some member changed that `lines` name: a token that is exactly a changed repo-relative path (after `<root>/` and
 * leading `../`), the same path under the gate's own scratch tree (`.../.premerge/cand-.../<path>`), or a bare file name
 * inside the package that printed the line. Never a mere suffix: `/x/cmd/foo/main.go` is not a root-level `main.go`.
 * Shared and generated files never count. `soft` says a line shows an error another member's change can cause.
 */
function namedFiles(lines, pkgDir, members) {
  const changed = new Set(members.flatMap((m) => m.files).filter((f) => !isSharedFile(f)));
  const found = new Set();
  let soft = false;
  for (const line of lines) {
    if (line.length > MAX_LINE) continue;
    const here = new Set();
    for (const m of line.matchAll(/[\w@.+~/<>-]+\.[A-Za-z]\w*(?=:\d|\b)/g)) {
      let tok = m[0].replace(/^<root>\//, '');
      const scratch = /^\/(?:[^/]+\/)*\.premerge\/cand-[^/]+\/(.+)$/.exec(tok);
      if (scratch) tok = scratch[1];
      else if (tok.startsWith('/')) continue;
      tok = tok.replace(/^(?:\.\.?\/)+/, '');
      const c = tok.includes('/') ? tok : `${pkgDir}/${tok}`;
      if (changed.has(c)) here.add(c);
    }
    for (const f of here) found.add(f);
    if (here.size && SOFT_ERROR.test(line)) soft = true;
  }
  return { files: found, soft };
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
 * @param {{adds?: (id: string, ident: string, file: string) => boolean}} [opts] `adds`: does the member's own diff ADD the
 *   declaration `ident` to `file`? Unknown counts as no: a clash is only an interaction when both members added it.
 * @returns {{certain: Map<string, string[]>, likely: Map<string, string[]>, interaction: Map<string, {with: string[], file: string, ident: string}>,
 *   unmapped: string[], ignored: number, explained: number}}
 *   `certain` / `likely`: ticket id -> its findings. `interaction`: ticket id (the later of the members that both
 *   changed the file) -> the clash. `unmapped` are the findings nobody can be blamed for.
 */
export function blameFindings(findings, members, details = new Map(), { adds = () => false, scoped = new Map() } = {}) {
  const claimed = new Map([...scoped].flatMap(([id, lines]) => lines.map((l) => [l, id])));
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
  // Another member changed Go code (a removed or renamed symbol, a new signature) that this member's errors may stem from.
  const othersChangedGo = (id) => members.some((m) => m.id !== id && m.files.some((f) => /\.go$/.test(f) && !/_test\.go$/.test(f)));
  const packages = [];
  const strays = [];
  for (const k of kinds) {
    if (claimed.has(k.raw)) { add(likely, claimed.get(k.raw), k.raw); continue; } // placed by what its target reads
    if (k.kind === 'aggregate' || (k.kind === 'test' && hasPackage)) { ignored += 1; continue; }
    if (k.kind === 'package') { packages.push(k); continue; }
    if (k.kind === 'detail') { strays.push(k); continue; }
    let owners = k.kind === 'path' && !isSharedFile(k.path) ? ownersOf(k.path, members) : [];
    if (k.clash && owners.length >= 2) owners = owners.filter((o) => adds(o.id, k.clash, k.path)); // both must ADD it, else it is no interaction
    if (k.clash && owners.length >= 2) {
      const later = owners.at(-1);
      const prev = interaction.get(later.id);
      interaction.set(later.id, { with: [...new Set([...(prev?.with ?? []), ...owners.slice(0, -1).map((o) => o.id)])], file: k.path, ident: k.clash });
      culpritFiles.add(k.path);
      continue;
    }
    if (owners.length !== 1) { unmapped.push(k.raw); continue; }
    if (k.soft && othersChangedGo(owners[0].id)) { add(likely, owners[0].id, k.raw); continue; } // may be another member's removal: re-gate evidence, no strike
    add(certain, owners[0].id, k.raw);
    culpritFiles.add(k.path);
  }
  // A failing package: its own output may name a file one member changed (certain) ...
  const rest = [];
  for (const k of packages) {
    const { files: named, soft } = namedFiles(details.get(k.path) ?? [], k.path, members);
    const byOne = new Set([...named].map((f) => ownersOf(f, members)).filter((o) => o.length === 1).map((o) => o[0].id));
    const pkgOwners = ownersOf(k.path, members);
    if (byOne.size === 1 && pkgOwners.every((o) => byOne.has(o.id)) && !(soft && othersChangedGo([...byOne][0]))) {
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

// A change to one of these can break any target.
const BUILDS_EVERYTHING = /^(?:Makefile|(?:.*\/)?[^/]*\.mk|tools\/ci\/.*)$/;
const ROLL_UP = new Set(['prescreen', 'ci', 'ci-fast', 'ci-full']); // targets that only run other targets
const NOT_A_FINDING = /^light-filter\/early-stop: /; // the light filter's own note that it stopped early
export const inScope = (file, scope) => BUILDS_EVERYTHING.test(file) || scope.some((s) => (s.startsWith('*.') ? file.endsWith(s.slice(1))
  : s.endsWith('/') ? file.startsWith(s) : file === s || file.endsWith(`/${s}`)));

/**
 * Sort a refusal's findings by what the failing make targets read.
 * @param {string[]} findings
 * @param {{id: string, files: string[]}[]} members
 * @param {Record<string, string[]>} scopes target -> the paths it reads: `dir/` (prefix), `*.ext`, or a file name
 * @param {(target: string) => Set<string>} outputOf the finding keys printed by that failing target
 * @returns {{impossible: string[], rest: string[], likely: Map<string, string[]>}} `impossible`: no member can have
 *   caused these (a target nobody changed an input of, and what it printed, unless a line names a member's file);
 *   `likely`: the only member that changed an input of a failing target, with that target's lines.
 */
export function scopeTriage(findings, members, scopes, outputOf) {
  const lines = findings.map(bareFinding).filter((f) => !NOT_A_FINDING.test(f));
  const failed = lines.map((f) => /^FAILED (\S+)$/.exec(f)?.[1]).filter(Boolean);
  const parts = failed.filter((t) => !ROLL_UP.has(t));
  const owners = new Map(parts.filter((t) => Object.hasOwn(scopes, t))
    .map((t) => [t, members.filter((m) => m.files.some((f) => inScope(f, scopes[t])))]));
  const nobody = parts.filter((t) => owners.get(t)?.length === 0);
  const namesMemberFile = (line) => {
    const k = classifyFinding(line);
    return k.kind === 'path' && !isSharedFile(k.path) && ownersOf(k.path, members).length > 0;
  };
  const possible = new Set(parts.filter((t) => !nobody.includes(t)).flatMap((t) => [...outputOf(t)]));
  const theirs = new Set(nobody.flatMap((t) => [...outputOf(t)]).filter((k) => !possible.has(k)));
  // Findings carry positions removed, as the keys do; a line printed with its position is matched without it.
  const keyed = (line) => line.replace(/^((?:<root>\/)?[\w@.+~/-]+\.\w+)(?::\d+){1,2}: /, '$1: ');
  const impossible = [];
  const rest = [];
  for (const line of lines) {
    const target = FAILED_LINE.exec(line)?.[1];
    const out = target
      ? (ROLL_UP.has(target) ? parts.length > 0 && parts.every((t) => nobody.includes(t)) : nobody.includes(target))
      : theirs.has(keyed(line)) && !namesMemberFile(line);
    (out ? impossible : rest).push(line);
  }
  const likely = new Map();
  for (const [target, own] of owners) {
    const printed = outputOf(target);
    const mine = rest.filter((l) => FAILED_LINE.exec(l)?.[1] === target || printed.has(keyed(l)));
    if (own.length !== 1 || mine.some(namesMemberFile)) continue; // a named file decides on its own
    likely.set(own[0].id, [...(likely.get(own[0].id) ?? []), ...mine]);
  }
  return { impossible, rest, likely };
}

/**
 * The plan for a refused train, or null to halve it.
 * @param {string[]} findings
 * @param {{id: string, files: string[]}[]} members in queue order
 * @param {Map<string, string[]>} [details] `packageDetails` of the gate logs
 * @param {{adds?: Function}} [opts] see `blameFindings`
 * @returns {null | {drop: Map<string, string[]>, suspect: Map<string, string[]>, interaction: Map<string, {with: string[], file: string, ident: string}>,
 *   keep: string[], ignored: number, explained: number, residual: string[]}}
 *   `drop`: refuse these now (certain). `interaction`: send back without a strike. `suspect`: gate each alone
 *   afterwards (likely). `keep`: gate together again. `residual`: findings nobody could be blamed for; they are only
 *   tolerated when a certain culprit or an interaction is dropped, because the kept tickets are gated again in full.
 */
export function planDrop(findings, members, details = new Map(), opts = {}) {
  if (members.length < 2 || !findings.length) return null;
  const { certain, likely, interaction, unmapped, ignored, explained } = blameFindings(findings, members, details, opts);
  const dropped = certain.size + interaction.size;
  if (!dropped && (!likely.size || unmapped.length)) return null;
  const out = new Set([...certain.keys(), ...interaction.keys(), ...likely.keys()]);
  return { drop: certain, suspect: likely, interaction, keep: members.map((m) => m.id).filter((id) => !out.has(id)), ignored, explained, residual: unmapped };
}

/**
 * The (member, identifier, file) triples a clash finding needs checked, for the caller to look up in each member's diff.
 * @param {string[]} findings
 * @returns {{file: string, ident: string}[]}
 */
export function clashCandidates(findings) {
  const out = new Map();
  for (const raw of findings) {
    const k = classifyFinding(raw);
    if (k.kind === 'path' && k.clash) out.set(`${k.path}\0${k.clash}`, { file: k.path, ident: k.clash });
  }
  return [...out.values()];
}

/** Does this `git diff -U0` text add a declaration of `ident` (`Type.Method` or `Name`)? */
export function diffAddsDeclaration(diff, ident) {
  const name = ident.split('.').at(-1).replace(/[^\w]/g, '');
  if (!name) return false;
  const re = new RegExp(`^\\+\\s*(?:(?:func|type|var|const)\\s+(?:\\([^)]*\\)\\s*)?)?${name}\\b`);
  return diff.split('\n').some((l) => l.length < MAX_LINE && re.test(l));
}
