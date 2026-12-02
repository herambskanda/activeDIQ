// The affected-only merge gate (ADR-0012 amendment A1, owner decision 2026-12-02): given the exact merge tree and the
// `main` commit under it, which jobs of `make ci` and which Go tests can this change? Everything else is left to the full
// run of `main` in the background. The answer errs in one direction only: anything not understood runs everything.
import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { resolveLiteral, testInputs, treeIndex, declarations } from './goinputs.mjs';
import { parseMakeDatabase } from './makedb.mjs';
import { estimateMinutes, readTimings } from './affectedtime.mjs';

const run = promisify(execFile);
const posix = path.posix;
export const PLANNER_DIR = path.dirname(fileURLToPath(import.meta.url));

// A change to one of these can change what any job does: run everything.
const FULL_FILE = [
  (f) => /(^|\/)go\.(mod|sum|work|work\.sum)$/.test(f),
  (f) => /(^|\/)Makefile$/.test(f) || f.endsWith('.mk'),
  (f) => f.startsWith('tools/ci/'),
  (f) => f === '.gitattributes',
];
// The path classes this planner knows. Anything else runs everything.
const KNOWN_DIRS = new Set(['cmd', 'internal', 'migrations', 'tools', 'proto', 'api', 'web', 'knowledge', 'factory', 'lab', 'packaging', 'security', 'sidecars', 'testdata', 'garage', '.github', '.claude', '.well-known', '.githooks', '.helm']);
const KNOWN_FILES = new Set(['README.md', 'SECURITY.md', 'CLAUDE.md', 'LICENSE', '.gitignore', '.gitleaks.toml', '.gitleaksignore', 'helm.yaml']);
// Under these a file that belongs to no package and that nothing reads is not understood.
const CODE_DIRS = ['cmd/', 'internal/'];

const WEB_CONFIG = /^web\/(package(-lock)?\.json|eslint[^/]*|eslint\/.*|proof\/.*|\.prettier[^/]*|tsconfig[^/]*\.json|vite[^/]*|vitest[^/]*)$/;
const WIX = /\.(wxs|wxi|wixproj|wixproj\.user|props|targets|rsp|mst|msp|msm|pcp|ps1)$|(^|\/)(nuget\.config|global\.json)$/i;
const ADR = 'knowledge/development/decisions/';
const ARCH = 'knowledge/development/architecture/';

/**
 * What each job of `make ci` reads, beside the paths its own source names (derived from the tree, see `toolInputs`).
 * `go`: any Go source anywhere. `added`: any new or renamed file (the check walks the tree for files that must not
 * exist). `closure`: the Go packages whose dependencies it compiles. `pkgs`: bound tests, run when one of these packages
 * is affected. `always`: cheap, or about history rather than files. A job of `make ci` that is not listed always runs.
 */
export const JOBS = Object.freeze({
  'lint-go': { go: true },
  'lint-web': { web: true },
  'test-web': { web: true },
  'build-web': { web: true },
  'test-go': { gotest: true },
  'gen-check': { tool: 'tools/gen/proto', paths: ['proto/', 'internal/proto/'] },
  'gen-modules-check': { tool: 'tools/gen/modules', go: true, paths: ['migrations/'] },
  'gen-api-check': { tool: 'tools/gen/api', go: true, paths: ['api/', 'web/src/api/', 'internal/platform/apihost/'] },
  'lint-api': { paths: ['api/', 'internal/platform/apihost/spec/', 'tools/apitools/'] },
  'fitness-modules': { tool: 'tools/fitness/modules', go: true, paths: [`${ARCH}blueprint.md`, 'web/src/'], added: true },
  'fitness-platform-scope': { pkgs: ['internal/compose/server'], paths: ['migrations/'] },
  'fitness-sso': { tool: 'tools/fitness/sso', go: true, paths: [`${ARCH}console-sso.md`, 'internal/platform/authn/sso/'] },
  'fitness-stack': { tool: 'tools/fitness/stack', go: true, added: true, paths: ['sidecars/', 'web/package.json', 'web/package-lock.json', 'knowledge/business/licensing/', ADR, 'proto/'] },
  'fitness-tenancy': { tool: 'tools/fitness/tenancy', go: true, paths: ['migrations/'] },
  'fitness-domain-keys': { tool: 'tools/fitness/domainkeys', go: true, paths: ['migrations/', 'knowledge/development/domain/'] },
  // Its activation row P3 boots the Samba lab (`make fitness-p3`) and runs the connector conformance suite against it.
  'fitness-profiles': { tool: 'tools/fitness/profiles', go: true, added: true, paths: ['packaging/', 'proto/', 'sidecars/', 'migrations/', `${ADR}0002-deployment-model.md`, 'web/package.json', 'lab/docker-compose.yml', 'lab/samba/', 'lab/seed/', 'lab/bin/'] },
  'fitness-proto': { tool: 'tools/fitness/proto', go: true, paths: ['proto/'] },
  'fitness-safeprim': { tool: 'tools/fitness/safeprim', go: true, added: true, paths: ['sidecars/', 'web/package.json', 'testdata/safe-primitives/'] },
  'fitness-corpus': { tool: 'tools/fitness/corpus', go: true, paths: ['testdata/safe-primitives/'] },
  'fitness-oracles': { tool: 'tools/fitness/oracles', go: true, paths: ['testdata/safe-primitives/', 'lab/'] },
  'fitness-api': { tool: 'tools/fitness/api', go: true, paths: ['api/', 'web/src/api/', 'web/eslint.config.js', 'web/proof/', 'web/package.json', 'web/package-lock.json', `${ARCH}threat-model.md`] },
  'fitness-operation': { tool: 'tools/fitness/operation', go: true, paths: [`${ADR}0005-operation-pipeline-and-audit-trail.md`, 'proto/', 'migrations/'] },
  'fitness-audit': { tool: 'tools/fitness/audit', go: true, paths: ['migrations/'] },
  'fitness-objectid': { tool: 'tools/fitness/objectid', go: true },
  'fitness-grantbootstrap': { tool: 'tools/fitness/grantbootstrap', go: true },
  'fitness-disclosure': { tool: 'tools/fitness/disclosure', paths: ['SECURITY.md', '.well-known/', 'security/'] },
  'fitness-packaging': { tool: 'tools/fitness/packaging', paths: ['packaging/'] },
  'fitness-host': { tool: 'tools/fitness/host', closure: ['cmd/server'], paths: ['packaging/', 'migrations/', 'lab/samba/'] },
  'fitness-agent-host': { tool: 'tools/fitness/agenthost', go: true, added: true, paths: ['packaging/', 'proto/'], match: WIX },
  'fitness-built-msi': { tool: 'tools/fitness/builtmsi', paths: ['packaging/'] },
  'fitness-update': { tool: 'tools/fitness/update', closure: ['internal/platform/updateverify'] },
  'fitness-update-offline': { tool: 'tools/fitness/update', closure: ['internal/platform/updateverify'] },
  'fitness-keys': { tool: 'tools/fitness/keycustody', go: true, paths: ['packaging/', 'migrations/'], staticVar: 'KEYS_FLAGS=-static-only' },
  'fitness-fleet-ca-scope': { tool: 'tools/fitness/fleetca', go: true, paths: ['migrations/'], staticVar: 'FLEETCA_FLAGS=-static-only' },
  'fitness-reports': { tool: 'tools/fitness/reports', go: true, paths: ['migrations/', 'internal/modules/reports/library/'], staticVar: 'REPORTS_FLAGS=-static-only' },
  'fitness-search': { tool: 'tools/fitness/search', go: true, paths: ['migrations/'], staticVar: 'SEARCH_FLAGS=-static-only' },
  'fitness-merge-order': { always: true },
  'fitness-group-member': { tool: 'tools/fitness/groupmember', go: true, paths: [`${ARCH}connector-contract.md`, `${ARCH}threat-model.md`] },
  'fitness-connector-repl': { tool: 'tools/fitness/connectorrepl', go: true, paths: [`${ARCH}connector-contract.md`, 'proto/'] },
  'fitness-connector-repl-fuzz': { tool: 'tools/fitness/connectorrepl', closure: ['internal/connector/ad/replxml'] },
  'fuzz-saml': { closure: ['internal/platform/authn/sso/saml'] },
  'workflows-check': { paths: ['.github/'] },
  'secrets-scan': { always: true },
  'vuln-scan': { go: true, paths: ['tools/vulnscan/', 'tools/vulntools/'] },
  'lab-test-unit': { paths: ['lab/'], scan: 'lab' },
  'lab-test-windows-unit': { paths: ['lab/'], scan: 'lab' },
  // The proofs show that each gate still refuses a violation. They read the gates themselves and the files proof.sh names.
  'ci-proof': { paths: ['tools/', '.github/workflows/', 'SECURITY.md', 'packaging/'], match: WEB_CONFIG, proofFiles: true },
});

// Reads the source does not show, found by recording a full run (lib/testreads.mjs): this test opens every file of the
// repository to find installer sources.
const SEEN_READS = Object.freeze({ 'tools/fitness/agenthost': ['*'] });

/** Goals of the full command: the word list after make's flags and variables. */
export const goalsOf = (argv) => argv.slice(1).filter((a) => !a.startsWith('-') && !a.includes('='));

const ECHO_ONLY = /^@?echo\s[^;&|<>`$]*$/;

/** The jobs behind `goals`: walking down through targets that only group others, in make's order. */
export function ciJobs(db, goals) {
  const out = [];
  const seen = new Set();
  const walk = (t) => {
    if (seen.has(t)) return;
    seen.add(t);
    const e = db.get(t);
    if (!e) return;
    if (e.recipe.some((l) => !ECHO_ONLY.test(l.trim()))) { out.push(t); return; }
    for (const d of e.deps) walk(d);
  };
  for (const g of goals) walk(g);
  return out;
}

async function sh(cwd, cmd, args, env) {
  const r = await run(cmd, args, { cwd, maxBuffer: 1 << 28, env: env ?? process.env, timeout: 300_000 });
  return r.stdout;
}

async function makeDatabase(dir) {
  try {
    return parseMakeDatabase(await sh(dir, 'make', ['-pRrq', ':'], { ...process.env, LC_ALL: 'C' }));
  } catch (err) {
    // `-q` exits non-zero by design; the database is on stdout all the same.
    if (typeof err.stdout === 'string' && err.stdout.includes('\n# files hash-table stats')) return parseMakeDatabase(err.stdout);
    throw err;
  }
}

const GO_FIELDS = ['ImportPath', 'Dir', 'Module', 'GoFiles', 'CgoFiles', 'IgnoredGoFiles', 'TestGoFiles', 'XTestGoFiles', 'Imports', 'TestImports', 'XTestImports', 'EmbedFiles', 'TestEmbedFiles', 'XTestEmbedFiles'];

/** The Go packages of the module in `dir`, with repository-relative directories. */
export async function goPackages(dir) {
  const out = await sh(dir, 'go', ['list', '-e', `-json=${GO_FIELDS.join(',')}`, './...']);
  const real = fs.realpathSync(dir);
  const packages = [];
  // `go list -json` prints one object after another.
  for (const chunk of out.split(/^\}\n/m)) {
    if (!chunk.trim()) continue;
    const p = JSON.parse(`${chunk}}`);
    const rel = path.relative(real, p.Dir);
    const at = (names) => (names ?? []).map((n) => posix.join(rel, n));
    packages.push({
      importPath: p.ImportPath, dir: rel, modulePath: p.Module?.Path,
      files: at([...(p.GoFiles ?? []), ...(p.CgoFiles ?? [])]),
      testFiles: at([...(p.TestGoFiles ?? []), ...(p.XTestGoFiles ?? [])]),
      imports: p.Imports ?? [], testImports: [...(p.TestImports ?? []), ...(p.XTestImports ?? [])],
      embed: at(p.EmbedFiles), testEmbed: at([...(p.TestEmbedFiles ?? []), ...(p.XTestEmbedFiles ?? [])]),
    });
  }
  return packages;
}

/** Dependency relations over the packages of the module. */
export function graph(packages) {
  const byImport = new Map(packages.map((p) => [p.importPath, p]));
  const byDir = new Map(packages.map((p) => [p.dir, p]));
  const importers = new Map();
  for (const p of packages) for (const i of p.imports) if (byImport.has(i)) (importers.get(i) ?? importers.set(i, []).get(i)).push(p);
  const deps = new Map();
  /** The package directories `dir` is built from, itself included; [] when it is no package. */
  const closureOf = (dir) => {
    const start = byDir.get(dir);
    if (!start) return [];
    if (!deps.has(dir)) {
      const seen = new Set([start]);
      const todo = [start];
      while (todo.length) for (const i of todo.pop().imports) { const q = byImport.get(i); if (q && !seen.has(q)) { seen.add(q); todo.push(q); } }
      deps.set(dir, [...seen].map((q) => q.dir));
    }
    return deps.get(dir);
  };
  return { byImport, byDir, importers, closureOf };
}

const under = (file, input) => (input.endsWith('/') ? file.startsWith(input) : file === input || file.startsWith(`${input}/`));

/** What each package's tests read, for the tree these packages and paths come from (a few seconds). */
export const inputsFor = (packages, read, index) => testInputs(packages, read, index, packages.find((p) => p.modulePath)?.modulePath, graph(packages).closureOf);

/** Whether a test input (`inputsOf`) covers one of the changed files. */
export function reads(inputs, changed) {
  for (const i of inputs) {
    const hit = i === '*' ? changed[0] : i === '*.go' ? changed.find((f) => f.endsWith('.go')) : i === '*.sql' ? changed.find((f) => f.endsWith('.sql')) : changed.find((f) => under(f, i));
    if (hit) return hit;
  }
  return null;
}

/**
 * The Go tests a change can affect: `full` package directories (everything in them), `only` single tests elsewhere whose
 * inputs changed, and `orphans` (changed files under cmd/ or internal/ that no package and no test accounts for).
 */
export function affectedTests({ packages, changes, read, index, learned = {}, inputs: known }) {
  const { byDir, importers, closureOf } = graph(packages);
  const inputs = known ?? inputsFor(packages, read, index);
  const built = new Set(); // packages whose built code changed: they and everything that imports them
  const own = new Set(); // packages whose own tests changed
  const why = new Map();
  const note = (p, f) => { if (!why.has(p.dir)) why.set(p.dir, f); };
  const orphans = [];
  const files = changes.map((c) => c.path);
  for (const { path: f, status } of changes) {
    let claimed = false;
    for (const p of packages) {
      if (p.embed.includes(f)) { built.add(p); note(p, f); claimed = true; }
      else if (p.testEmbed.includes(f)) { own.add(p); note(p, f); claimed = true; }
    }
    const parts = f.split('/');
    for (let i = parts.length - 1; i > 0; i--) {
      const p = byDir.get(parts.slice(0, i).join('/'));
      if (!p) continue;
      const direct = i === parts.length - 1;
      if (direct && f.endsWith('.go') && !f.endsWith('_test.go')) { built.add(p); note(p, f); }
      else if (!claimed) { own.add(p); note(p, f); }
      claimed = true;
      break;
    }
    // A package that is gone: what imported it had to change too, but nothing here says what read its files.
    if (!claimed && f.endsWith('.go') && status === 'D' && CODE_DIRS.some((d) => f.startsWith(d))) orphans.push(f);
    else if (!claimed && CODE_DIRS.some((d) => f.startsWith(d))) orphans.push(f);
  }
  const full = new Set(built);
  const todo = [...built];
  while (todo.length) {
    const p = todo.pop();
    for (const q of importers.get(p.importPath) ?? []) if (!full.has(q)) { full.add(q); todo.push(q); note(q, why.get(p.dir)); }
  }
  const compiled = new Set([...full].map((p) => p.importPath));
  for (const p of packages) {
    const via = p.testImports.find((i) => compiled.has(i));
    if (via) { own.add(p); note(p, `${why.get(packages.find((q) => q.importPath === via).dir)} (through a test import)`); }
  }
  for (const p of own) full.add(p);

  const only = new Map();
  const read_ = new Set();
  for (const p of packages) {
    const i = inputs.get(p.dir);
    if (!i) continue;
    const extra = new Set([...i.whole, ...(SEEN_READS[p.dir] ?? []), ...(learned[p.dir] ?? [])]);
    const hit = reads(extra, files);
    if (hit) { full.add(p); note(p, hit); }
    for (const f of files) {
      if (reads([...extra].filter((x) => !x.startsWith('*')), [f]) || [...i.tests.values()].some((s) => reads([...s].filter((x) => !x.startsWith('*')), [f]))) read_.add(f);
    }
    if (full.has(p)) continue;
    const names = [...i.tests].filter(([, s]) => reads(s, files)).map(([n]) => n);
    if (names.length) only.set(p.dir, names.sort());
  }
  return {
    full: [...full].filter((p) => p.testFiles.length).map((p) => p.dir).sort(),
    built: [...full].map((p) => p.dir),
    only,
    why,
    orphans: orphans.filter((f) => !read_.has(f)),
  };
}

/** The repository paths the non-test source of a tool (or script folder) names. */
export function namedPaths(files, read, index, dir) {
  const out = new Set();
  for (const f of files) {
    const strings = f.endsWith('.go') ? declarations(read(f)).flatMap((d) => d.strings) : [...read(f).matchAll(/["'`]([^"'`\n]{2,200})["'`]/g)].map((m) => m[1]);
    for (const s of strings) {
      const r = resolveLiteral(s, f.endsWith('.go') ? dir : posix.dirname(f), index);
      if (r?.path && r.path.includes('/') && !r.path.startsWith(`${dir}/`)) out.add(r.path);
    }
  }
  return out;
}

/** The files of this repository that tools/ci/proof.sh names: its throw-away trees are copies of them. */
export function proofFiles(text, index) {
  const out = new Set();
  for (const m of text.matchAll(/[\w.][\w./-]+\.[A-Za-z]+/g)) if (m[0].includes('/') && index.all.has(m[0])) out.add(m[0]);
  return out;
}

/**
 * Which jobs of the full command a change needs, and why. Pure over the facts it is given.
 * @returns {{jobs: Map<string, string>, vars: string[]}}
 */
export function selectJobs({ jobs, changes, tests, packages, read, index, allFiles, cache = new Map() }) {
  const { closureOf } = graph(packages);
  const files = changes.map((c) => c.path);
  const goChanged = files.find((f) => f.endsWith('.go'));
  const added = changes.find((c) => c.status === 'A')?.path;
  const affected = new Set([...tests.built, ...tests.only.keys()]);
  const first = (pred) => files.find(pred);
  const inClosure = (dirs) => {
    const set = new Set(dirs.flatMap((d) => closureOf(d)));
    return first((f) => [...set].some((d) => posix.dirname(f) === d || f.startsWith(`${d}/testdata/`)));
  };
  const memo = (key, make) => { if (!cache.has(key)) cache.set(key, make()); return cache.get(key); };
  const webReads = () => memo('web', () => namedPaths(allFiles.filter((f) => /^web\/(src|tests?|eslint|scripts)\/.*\.(ts|tsx|js|mjs)$|^web\/[^/]+\.(ts|js|mjs)$/.test(f)), read, index, 'web'));
  const labReads = () => memo('lab', () => namedPaths(allFiles.filter((f) => /^lab\/.*\.(py|sh)$/.test(f)), read, index, 'lab'));
  const chosen = new Map();
  const vars = [];
  for (const job of jobs) {
    const rule = JOBS[job];
    if (!rule) { chosen.set(job, 'no rule says what it reads'); continue; }
    if (rule.always) { chosen.set(job, 'always run'); continue; }
    if (rule.gotest) {
      if (tests.full.length || tests.only.size) chosen.set(job, `${tests.full.length} package(s) and single tests in ${tests.only.size}`);
      continue;
    }
    // What decides whether the job runs at all, apart from "some Go file changed".
    let direct = null;
    if (rule.paths) direct = first((f) => rule.paths.some((p) => under(f, p)));
    if (!direct && rule.match) direct = first((f) => rule.match.test(f));
    if (!direct && rule.added && added) direct = added;
    if (!direct && rule.web) direct = first((f) => f.startsWith('web/') || reads(webReads(), [f]));
    if (!direct && rule.scan === 'lab') direct = reads(labReads(), files);
    if (!direct && rule.proofFiles && allFiles.includes('tools/ci/proof.sh')) direct = reads(proofFiles(read('tools/ci/proof.sh'), index), files);
    let toolFiles = [];
    if (rule.tool) {
      direct ??= first((f) => f.startsWith(`${rule.tool}/`));
      toolFiles = allFiles.filter((f) => f.startsWith(`${rule.tool}/`) && f.endsWith('.go') && !f.endsWith('_test.go') && !f.includes('/testdata/'));
      direct ??= reads(memo(rule.tool, () => namedPaths(toolFiles, read, index, rule.tool)), files.filter((f) => !f.endsWith('.go')));
      direct ??= inClosure(packages.filter((p) => p.dir === rule.tool || p.dir.startsWith(`${rule.tool}/`)).map((p) => p.dir).filter(() => !rule.go));
    }
    if (!direct && rule.closure) direct = inClosure(rule.closure);
    if (!direct && rule.pkgs) direct = rule.pkgs.find((d) => affected.has(d));
    const reason = direct ?? (rule.go ? goChanged : null);
    if (!reason) continue;
    chosen.set(job, reason);
    if (rule.staticVar) {
      // Its bound tests live in the packages its source names; when none of them can have changed, the static rules do.
      const bound = [...memo(rule.tool, () => namedPaths(toolFiles, read, index, rule.tool))].filter((p) => packages.some((q) => q.dir === p));
      if (!direct && bound.length && !bound.some((d) => affected.has(d))) vars.push(rule.staticVar);
    }
  }
  return { jobs: chosen, vars };
}

/** The changed paths between two commits of `dir`. */
export async function changesBetween(dir, base, head = 'HEAD') {
  const out = (await sh(dir, 'git', ['diff', '--name-status', '--no-renames', '-z', base, head])).split('\0');
  const changes = [];
  for (let i = 0; i + 1 < out.length; i += 2) changes.push({ status: out[i][0], path: out[i + 1] });
  return changes;
}

/** Everything about a tree the planner needs, read once. `base` adds the paths that tree had (a removed file counts). */
export async function readTree(dir, base) {
  const list = async (rev) => (await sh(dir, 'git', ['ls-tree', '-r', '--name-only', '-z', rev])).split('\0').filter(Boolean);
  const allFiles = await list('HEAD');
  const index = treeIndex(base ? [...allFiles, ...await list(base)] : allFiles);
  const cache = new Map();
  const read = (f) => {
    if (!cache.has(f)) { try { cache.set(f, fs.readFileSync(path.join(dir, f), 'utf8')); } catch { cache.set(f, ''); } }
    return cache.get(f);
  };
  return { dir, allFiles, index, read, packages: await goPackages(dir), db: await makeDatabase(dir) };
}

/**
 * The plan for a set of changes on a tree already read. `argv` is the full gate command (`make … ci`).
 * @returns {{full: boolean, reasons: string[], argv: string[], jobs: string[], skipped: string[], why: object,
 *   goPackages: string[], goOnly: Record<string, string[]>, changed: number, minutes: {total: number, go: number}}}
 */
export function planChanges(tree, changes, argv, { learned, timings = readTimings() } = {}) {
  const jobs = ciJobs(tree.db, goalsOf(argv));
  const files = changes.map((c) => c.path);
  const everyPackage = () => tree.packages.filter((p) => p.testFiles.length).map((p) => p.dir);
  const whole = (reasons, rest = {}) => ({
    full: true, reasons, argv, jobs, skipped: [], why: {}, goPackages: everyPackage(), goOnly: {}, changed: files.length,
    minutes: estimateMinutes(timings, jobs, everyPackage(), {}, []), ...rest,
  });
  if (argv[0] !== 'make') return whole(['the gate command is not make']);
  if (!jobs.length || !jobs.includes('test-go')) return whole(['the jobs of the gate command cannot be read from make']);
  const reasons = [];
  for (const f of files) {
    if (FULL_FILE.some((is) => is(f))) reasons.push(`${f} can change what any job does`);
    else if (!(f.includes('/') ? KNOWN_DIRS.has(f.split('/')[0]) : KNOWN_FILES.has(f))) reasons.push(`${f} is of no known path class`);
  }
  if (reasons.length) return whole(reasons.slice(0, 5));
  tree.inputs ??= inputsFor(tree.packages, tree.read, tree.index); // read once; planning several changes of one tree is cheap
  const tests = affectedTests({ packages: tree.packages, changes, read: tree.read, index: tree.index, learned, inputs: tree.inputs });
  if (tests.orphans.length) return whole(tests.orphans.slice(0, 5).map((f) => `${f} belongs to no package and no test is known to read it`));
  if (!tree.read('tools/ci/ci.mk').includes('$(GO_TEST_PKGS)')) return whole(['this tree has no test-go that takes a package list']);
  tree.cache ??= new Map();
  const { jobs: chosen, vars } = selectJobs({ jobs, changes, tests, packages: tree.packages, read: tree.read, index: tree.index, allFiles: tree.allFiles, cache: tree.cache });
  const only = Object.fromEntries(tests.only);
  const goals = jobs.filter((j) => chosen.has(j));
  const names = [...new Set(Object.values(only).flat())].sort();
  const goVars = chosen.has('test-go') ? [
    `GO_TEST_PKGS=${tests.full.map((d) => `./${d}`).join(' ')}`,
    `GO_TEST_ONLY=${names.join(',')}`,
    `GO_TEST_ONLY_PKGS=${Object.keys(only).sort().map((d) => `./${d}`).join(' ')}`,
  ] : [];
  const flags = argv.slice(1).filter((a) => a.startsWith('-') || a.includes('='));
  return {
    full: false, reasons: [], argv: ['make', ...flags, ...goVars, ...vars, ...goals], jobs: goals,
    skipped: jobs.filter((j) => !chosen.has(j)), why: Object.fromEntries(chosen), goPackages: tests.full, goOnly: only, changed: files.length,
    minutes: estimateMinutes(timings, goals, tests.full, only, vars),
  };
}

/** The plan for the commit checked out in `dir` against `base`. */
export async function planAffected({ dir, base, argv = ['make', '-k', 'ci'], learned, timings }) {
  return planChanges(await readTree(dir, base), await changesBetween(dir, base), argv, { learned, timings });
}

/** Run one of this directory's `bin/` planners in a process of its own, so a caller's event loop is not held. */
export function inChild(bin, args, input, timeoutMs = 300_000) {
  return new Promise((resolve, reject) => {
    const child = execFile(process.execPath, [path.join(PLANNER_DIR, '..', 'bin', bin), ...args], { maxBuffer: 1 << 26, timeout: timeoutMs }, (err, stdout, stderr) => {
      if (err) { reject(new Error(`${bin}: ${(stderr || err.message).trim().split('\n').slice(-3).join(' | ')}`)); return; }
      try { resolve(JSON.parse(stdout)); } catch { reject(new Error(`${bin} printed no JSON`)); }
    });
    child.stdin.end(input);
  });
}

/** `planAffected` in a process of its own. */
export const planInChild = ({ dir, base, argv, learned }) => inChild('affected-plan', ['--repo', dir, '--base', base, '--stdin', '--json'], JSON.stringify({ argv, learned }));

/** One paragraph saying what a plan runs, for logs and verdicts. */
export function describePlan(plan) {
  if (plan.full) return `full gate: ${plan.reasons.join('; ')}`;
  const single = Object.values(plan.goOnly).flat().length;
  return `affected-only gate: ${plan.jobs.length} of ${plan.jobs.length + plan.skipped.length} job(s), Go tests of ${plan.goPackages.length} package(s)${single ? ` and ${single} single test(s) in ${Object.keys(plan.goOnly).length} more` : ''} (about ${Math.round(plan.minutes.total)} min)`;
}
