// Which files outside its own directory can each Go test read? (affected-only gate, ADR-0012 amendment A1.)
//
// A static over-approximation from the source: string literals that name paths of this repository, plus the ways a test
// finds the repository root, walks it, or runs `go`/`git` on it. Wrong only in one safe direction by design: a literal
// that merely mentions a path selects a test that did not need to run. What it cannot see (a path built from pieces that
// are not literals) is covered by the reads recorded in the full run of `main` (lib/affected.mjs `learned`).
import path from 'node:path';

const posix = path.posix;
const TOP_LEVEL = /^(func|var|const|type|import)\b/;
const TEST_NAME = /^(Test|Fuzz|Example)(?![a-z])\w*$/;
const CODE_TOPS = new Set(['cmd', 'internal', 'migrations', 'tools']);

/**
 * Split gofmt-formatted Go source into top-level declarations. Comments are dropped; text inside string literals never
 * starts a declaration.
 * @returns {{kind: string, text: string, strings: string[], code: string}[]}
 */
export function declarations(source) {
  const decls = [];
  let cur = { kind: 'head', text: '', strings: [], code: '' };
  let i = 0;
  const n = source.length;
  let lineStart = true;
  const push = (s, code = true) => { cur.text += s; if (code) cur.code += s; };
  while (i < n) {
    const c = source[i];
    if (lineStart) {
      const m = TOP_LEVEL.exec(source.slice(i, i + 8));
      if (m) { decls.push(cur); cur = { kind: m[1], text: '', strings: [], code: '' }; }
      lineStart = false;
    }
    if (c === '/' && source[i + 1] === '/') { const e = source.indexOf('\n', i); i = e < 0 ? n : e; continue; }
    if (c === '/' && source[i + 1] === '*') { const e = source.indexOf('*/', i + 2); i = e < 0 ? n : e + 2; push(' '); continue; }
    if (c === '"' || c === '\'') {
      let j = i + 1;
      while (j < n && source[j] !== c && source[j] !== '\n') j += source[j] === '\\' ? 2 : 1;
      if (c === '"') cur.strings.push(source.slice(i + 1, j));
      push(source.slice(i, j + 1), false);
      cur.code += ' "" ';
      i = j + 1;
      continue;
    }
    if (c === '`') {
      let j = source.indexOf('`', i + 1);
      if (j < 0) j = n;
      cur.strings.push(source.slice(i + 1, j));
      push(source.slice(i, j + 1), false);
      cur.code += ' "" ';
      i = j + 1;
      continue;
    }
    push(c);
    if (c === '\n') lineStart = true;
    i++;
  }
  decls.push(cur);
  return decls;
}

/** The names a declaration declares, and whether it is a method. */
function declNames(decl) {
  if (decl.kind === 'func') {
    const method = /^func\s*\([^)]*\)\s*([A-Za-z_]\w*)/.exec(decl.code);
    if (method) return { names: [method[1]], method: true };
    const fn = /^func\s+([A-Za-z_]\w*)/.exec(decl.code);
    return { names: fn ? [fn[1]] : [], method: false };
  }
  if (decl.kind === 'import' || decl.kind === 'head') return { names: [], method: false };
  const grouped = new RegExp(`^${decl.kind}\\s*\\(`).test(decl.code);
  const names = grouped
    ? [...decl.code.matchAll(/^\t([A-Za-z_]\w*)/gm)].map((m) => m[1])
    : [...decl.code.matchAll(new RegExp(`^${decl.kind}\\s+([A-Za-z_]\\w*)`, 'g'))].map((m) => m[1]);
  return { names, method: false };
}

/** alias → imported package path, from a file's import declarations. */
function imports(decls) {
  const out = new Map();
  for (const d of decls) {
    if (d.kind !== 'import') continue;
    for (const m of d.text.matchAll(/(?:^|\(|\n)\s*(?:import\s+)?(?:([A-Za-z_.]\w*)\s+)?"([^"]+)"/g)) {
      const alias = m[1] ?? m[2].split('/').pop();
      out.set(alias, m[2]);
    }
  }
  return out;
}

/** A repository index: which paths exist (files and directories), and the top-level directories. */
export function treeIndex(files) {
  const all = new Set();
  const top = new Set();
  const topFiles = new Set();
  for (const f of files) {
    all.add(f);
    const parts = f.split('/');
    if (parts.length === 1) topFiles.add(f); else top.add(parts[0]);
    for (let i = parts.length - 1; i > 0; i--) {
      const d = parts.slice(0, i).join('/');
      if (all.has(d)) break;
      all.add(d);
    }
  }
  return { all, top, topFiles };
}

const GLOBBY = /[*?[\]{}%$<>|]/;

/** Cut a literal at its first segment that is a pattern or a format verb. */
function literalPrefix(s) {
  const out = [];
  for (const seg of s.split('/')) {
    if (seg !== '...' && GLOBBY.test(seg)) break;
    if (seg === '...') break;
    out.push(seg);
  }
  return out.join('/').replace(/\/+$/, '');
}

const within = (p, dir) => dir !== '' && (p === dir || p.startsWith(`${dir}/`));

/**
 * What one literal names, seen from a package in `pkgDir`: `{root: true}` the repository root, `{path}` a repository
 * path, `{bare}` a top-level name that only counts once the declaration is known to work from the root, or null.
 */
export function resolveLiteral(lit, pkgDir, index) {
  if (!lit || lit.length > 200 || /[\s\\]/.test(lit)) return null;
  if (lit === '..') return null; // as often a string comparison as a path; joined with others it is `../..`
  if (lit.startsWith('../')) {
    const cut = literalPrefix(lit);
    if (!cut) return null;
    let p = posix.normalize(posix.join(pkgDir || '.', cut)).replace(/\/+$/, '');
    if (p === '..' || p.startsWith('../')) return null;
    if (p === '.' || p === '') return { root: true };
    return index.all.has(p) && !within(p, pkgDir) ? { path: p } : null;
  }
  const s = literalPrefix(lit.replace(/^(\.\/)+/, ''));
  if (!s) return null;
  if (index.top.has(s) || index.topFiles.has(s)) return { bare: s };
  const parts = s.split('/');
  if (parts.length < 2 || !index.top.has(parts[0])) return null;
  return index.all.has(s) && !within(s, pkgDir) ? { path: s } : null;
}

/** Literals joined into one path by `Join(…, "a", "b")` or `"a" / "b"`. */
function joinedLiterals(text) {
  const out = [];
  for (const m of text.matchAll(/Join\(([^()]*(?:\([^()]*\)[^()]*)*)\)/g)) {
    let run = [];
    const flush = () => { if (run.length > 1) out.push(run.join('/')); run = []; };
    for (const arg of m[1].split(',')) {
      const lit = /^\s*"([^"\\]*)"\s*$/.exec(arg);
      if (lit) run.push(lit[1]); else flush();
    }
    flush();
  }
  return out;
}

const emptyFacts = () => ({ paths: new Set(), rooted: new Set(), bare: new Set(), pkgRefs: new Set(), relative: false, rootRef: false, rootHelper: false, walks: false, execGo: false, loads: false, execGit: false, goFilter: false, sqlFilter: false });
function addFacts(into, from) {
  for (const k of ['paths', 'rooted', 'bare', 'pkgRefs']) for (const v of from[k]) into[k].add(v);
  for (const k of ['skips', 'relative', 'rootRef', 'rootHelper', 'walks', 'execGo', 'loads', 'execGit', 'goFilter', 'sqlFilter']) into[k] ||= from[k];
  return into;
}

const HELPER = /\b(repoRoot|RepoRoot|moduleRoot|ModuleRoot|repositoryRoot|projectRoot)\w*\s*\(|runtime\.Caller\s*\(/;
const WALK = /\b(WalkDir|filepath\.Walk|ParseDir|ReadDir|Glob|DirFS)\s*\(/;

function factsOf(decl, pkgDirs, index, modulePath) {
  const f = emptyFacts();
  // Looking for `go.mod` upwards is how code finds the root; writing or reading one in a tree it was given is not.
  f.rootHelper = HELPER.test(decl.code) || /\bStat\(\s*filepath\.Join\([^\n]*"go\.mod"\)/.test(decl.text);
  f.walks = WALK.test(decl.code);
  f.skips = /\bSkipDir\b/.test(decl.code); // a walk that skips directories is a broad one
  const argvGo = /"go",\s*"(list|build|run|test|vet|env)"/.test(decl.text) || /Command(Context)?\([^)]*"go"/.test(decl.text);
  f.execGo = argvGo;
  f.loads = /packages\.Load\s*\(/.test(decl.code);
  f.execGit = /Command(Context)?\([^)]*"git"/.test(decl.text);
  f.goFilter = decl.strings.includes('.go') || /parser\.ParseDir|parser\.ParseFile/.test(decl.code);
  f.sqlFilter = decl.strings.some((s) => s.endsWith('.sql'));
  const literals = [...decl.strings, ...joinedLiterals(decl.text)];
  // Bare names of directories that hold no Go code are mostly lists of what a walk leaves out; they count as a read
  // only where one is joined onto a path.
  const joinArgs = new Set([...decl.text.matchAll(/Join\([^\n]*/g)].flatMap((m) => [...m[0].matchAll(/"([\w.-]+)"/g)].map((x) => x[1])));
  for (const lit of literals) {
    if (modulePath && lit.startsWith(`${modulePath}/`)) { f.pkgRefs.add(literalPrefix(lit.slice(modulePath.length + 1))); continue; }
    if ((lit === './...' || lit === '...') && (f.execGo || f.loads)) { f.loads = true; continue; }
    for (const dir of pkgDirs) {
      const r = resolveLiteral(lit, dir, index);
      if (!r) continue;
      if (lit.startsWith('../')) f.relative = true;
      if (r.root) f.rootRef = true;
      else if (r.path) (lit.startsWith('../') ? f.paths : f.rooted).add(r.path);
      else if (CODE_TOPS.has(r.bare) ? !f.skips : joinArgs.has(r.bare) || index.topFiles.has(r.bare)) f.bare.add(r.bare);
    }
  }
  return f;
}

// A test runs in its package's directory, so a path named from the root is only a read for code that finds the root.
const relevant = (f) => f.rootRef || f.rootHelper || f.paths.size > 0;
// Product code counts only when it works from the repository (finds its root, or names a path relative to itself): a
// path in an error message or an import allow-list is not a read.
const productFacts = (f) => (f.rootRef || f.rootHelper || f.relative ? f : { ...emptyFacts(), walks: f.walks, skips: f.skips, execGo: f.execGo, loads: f.loads, execGit: f.execGit, goFilter: f.goFilter, sqlFilter: f.sqlFilter, rooted: f.rooted, bare: f.bare });

/** The inputs the combined facts of a test amount to: repository paths, `*.go` (any Go source), `*.sql`, or `*` (anything). */
export function inputsOf(f, closureOf, test = true) {
  const out = new Set(f.paths);
  const rootAware = f.rootRef || f.rootHelper;
  if (rootAware) for (const b of [...f.rooted, ...f.bare]) if (b !== 'go.mod') out.add(b);
  const whole = () => { if (f.goFilter) { out.add('*.go'); if (f.sqlFilter) out.add('*.sql'); } else out.add('*'); };
  if (f.walks && (f.rootRef || (f.rootHelper && (f.skips || !out.size)))) whole();
  if (f.loads && rootAware) out.add('*.go');
  if (f.execGit && rootAware) out.add('*');
  if (f.execGo) {
    const named = [...out, ...f.pkgRefs].filter((p) => closureOf(p).length);
    for (const p of named) for (const d of closureOf(p)) out.add(d);
    if (!named.length && rootAware) out.add('*.go');
  }
  // It finds the repository and nothing says what it takes from it: it may be anything.
  if (test && rootAware && !out.size) whole();
  return out;
}

/**
 * Per test package: the inputs every test of it can read (`whole`: TestMain, init, package-level values, and helpers
 * nothing names) and the inputs of single tests (`tests`).
 *
 * @param {{dir: string, importPath: string, files: string[], testFiles: string[]}[]} packages repository-relative
 * @param {(file: string) => string} read
 * @param {ReturnType<typeof treeIndex>} index
 * @param {string} modulePath
 * @param {(dir: string) => string[]} closureOf directories a package directory depends on (itself included), [] if none
 * @returns {Map<string, {whole: Set<string>, tests: Map<string, Set<string>>}>} keyed by package directory
 */
export function testInputs(packages, read, index, modulePath, closureOf) {
  const byImport = new Map(packages.map((p) => [p.importPath, p]));
  const parse = (pkg, files, pkgDirs) => {
    const decls = [];
    for (const file of files) {
      const parsed = declarations(read(file));
      const imp = imports(parsed);
      for (const d of parsed) {
        if (d.kind === 'import' || d.kind === 'head') continue;
        const { names, method } = declNames(d);
        const idents = new Set(d.code.match(/[A-Za-z_]\w*/g) ?? []);
        const selectors = [...d.code.matchAll(/\b([A-Za-z_]\w*)\.([A-Z]\w*)/g)].filter((m) => imp.has(m[1])).map((m) => [imp.get(m[1]), m[2]]);
        decls.push({ kind: d.kind, names, method, idents, selectors, imports: imp, facts: factsOf(d, pkgDirs, index, modulePath) });
      }
    }
    return decls;
  };

  // What the non-test code of each package can make an importer read.
  const libs = new Map();
  const lib = (pkg, seen = new Set()) => {
    if (libs.has(pkg.importPath)) return libs.get(pkg.importPath);
    const result = { exported: new Map(), whole: emptyFacts(), any: false };
    if (seen.has(pkg.importPath)) return result;
    seen.add(pkg.importPath);
    const decls = parse(pkg, pkg.files, [pkg.dir]);
    for (const d of decls) d.facts = productFacts(d.facts);
    for (const d of decls) {
      for (const [ip, name] of d.selectors) {
        const other = byImport.get(ip);
        if (!other || other === pkg) continue;
        const o = lib(other, seen);
        if (o.exported.has(name)) addFacts(d.facts, o.exported.get(name));
      }
    }
    const reach = closures(decls);
    for (const d of decls) {
      const f = reach(d);
      if (!relevant(f) && !f.rooted.size) continue; // a constant naming a path counts for whoever finds the root with it
      result.any = true;
      if (d.method || d.names.includes('init') || d.kind === 'var') addFacts(result.whole, f);
      for (const name of d.names) if (/^[A-Z]/.test(name) && !d.method) result.exported.set(name, addFacts(result.exported.get(name) ?? emptyFacts(), f));
    }
    libs.set(pkg.importPath, result);
    return result;
  };

  const out = new Map();
  for (const pkg of packages) {
    if (!pkg.testFiles.length) continue;
    const own = parse(pkg, [...pkg.files, ...pkg.testFiles], [pkg.dir]);
    const ownCount = parse(pkg, pkg.files, [pkg.dir]).length;
    own.forEach((d, i) => { if (i < ownCount) d.facts = productFacts(d.facts); });
    const whole = emptyFacts();
    for (const d of own) {
      for (const [ip, name] of d.selectors) {
        const other = byImport.get(ip);
        if (!other || other === pkg) continue;
        const o = lib(other);
        if (o.exported.has(name)) addFacts(d.facts, o.exported.get(name));
        if (o.any && relevant(o.whole)) addFacts(whole, o.whole);
      }
    }
    const reach = closures(own);
    const reached = new Set();
    const tests = new Map();
    for (const d of own) {
      const name = d.names[0];
      if (d.kind !== 'func' || d.method || !name) continue;
      if (name === 'TestMain' || name === 'init') addFacts(whole, reach(d, reached));
      else if (TEST_NAME.test(name)) {
        const inputs = inputsOf(reach(d, reached), closureOf);
        if (inputs.size) tests.set(name, inputs);
      }
    }
    // A read nothing leads to from a test (a value used by reflection, a method behind an interface): any test may do it.
    for (const d of own) if (!reached.has(d) && relevant(d.facts)) addFacts(whole, reach(d, reached));
    out.set(pkg.dir, { whole: inputsOf(whole, closureOf, false), tests });
  }
  return out;
}

/** `reach(decl)`: the facts of a declaration and of every declaration of the same set it names, directly or not. */
function closures(decls) {
  const byName = new Map();
  for (const d of decls) for (const n of d.names) (byName.get(n) ?? byName.set(n, []).get(n)).push(d);
  return (start, visited) => {
    const f = emptyFacts();
    const seen = new Set([start]);
    const todo = [start];
    while (todo.length) {
      const d = todo.pop();
      visited?.add(d);
      addFacts(f, d.facts);
      for (const id of d.idents) {
        for (const next of byName.get(id) ?? []) {
          // Tests do not call each other; a method name that equals a test's says nothing.
          if (!seen.has(next) && !(next.kind === 'func' && TEST_NAME.test(next.names[0] ?? ''))) { seen.add(next); todo.push(next); }
        }
      }
    }
    return f;
  };
}
