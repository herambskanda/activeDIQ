// Package static is check T5 of ADR-0002: go/analysis rules over the product source that keep the
// tenancy boundary where the database checks (T2–T4) cannot see it. One analyzer applies every rule;
// each diagnostic's message starts with its rule name. What the registry lists is recorded as it is
// seen, so entries that match nothing can be reported as stale.
package static

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"

	"github.com/skenzeriq/activediq/tools/fitness/tenancy/registry"
)

// Config says where each tenancy role lives (repo-relative package directories; a directory includes
// its subpackages unless a rule says "exactly") and what the registry exempts.
type Config struct {
	Module       string // go.mod module path
	StoreDir     string // the data-access package: pgx, set_config, WithTenantTx, WithPlatform
	TenantDir    string // defines tenant.ID
	AuthnDir     string // may mint tenant.ID
	JobsDir      string // the job wrapper: may mint tenant.ID, the only importer of River
	ReportSQLDir string // the report compiler's identifier registry
	FleetSQLDir  string // the only package that may name fleet_ca_trust_anchors in SQL (F-POOL-1)
	AuditSQLDir  string // the only package that may name audit_event in SQL (ADR-0005 rule 11)
	Registry     *registry.Registry
}

// DefaultConfig is the layout of blueprint §1.1.
func DefaultConfig(module string, reg *registry.Registry) *Config {
	return &Config{Module: module, StoreDir: "internal/platform/store", TenantDir: "internal/platform/tenant",
		AuthnDir: "internal/platform/authn", JobsDir: "internal/platform/jobs",
		ReportSQLDir: "internal/platform/store/reportsql", FleetSQLDir: "internal/platform/fleet/fleetsql", AuditSQLDir: "internal/platform/audit", Registry: reg}
}

// PoolFunction is the SECURITY DEFINER reader of every tenant's CA certificates (fleet-contract, T-0712).
const PoolFunction = "fleet_ca_trust_anchors"

// Observed records what the analysis saw, for the registry's staleness check.
type Observed struct {
	mu         sync.Mutex
	Packages   map[string]bool // repo-relative package directories
	Funcs      map[string]bool // dir.Func and dir.Recv.Method
	WithPlat   map[string]bool // functions that use WithPlatform
	Mints      map[string]bool // functions that mint a tenant.ID
	JobTypes   map[string]bool // dir.Type for every job type
	TenantType bool            // the tenant package declares ID
}

func NewObserved() *Observed {
	return &Observed{Packages: map[string]bool{}, Funcs: map[string]bool{}, WithPlat: map[string]bool{}, Mints: map[string]bool{}, JobTypes: map[string]bool{}}
}

func (o *Observed) set(m map[string]bool, k string) { o.mu.Lock(); m[k] = true; o.mu.Unlock() }

// Rule names (the prefix of every message).
const (
	RulePgx        = "pgx-boundary"
	RuleRiver      = "river-boundary"
	RuleSetConfig  = "set-config-text"
	RuleGlobalSQL  = "global-table-sql"
	RulePoolSQL    = "pool-function-sql"
	RuleAuditSQL   = "audit-event-sql"
	RuleMint       = "tenant-id-minting"
	RuleWithPlat   = "with-platform-site"
	RuleJob        = "job-carries-tenant"
	RuleIDDecoders = "tenant-id-decoder"
)

var (
	// AuditEventRe matches the audit chain table by name, with or without a schema prefix or quotes.
	AuditEventRe = regexp.MustCompile(`(?i)\baudit_event\b`)
	setConfigRe  = regexp.MustCompile(`(?i)\bset_config\b`)
	// A statement that starts with SET or RESET and changes a session setting, role or authorization.
	setStmtRe = regexp.MustCompile(`(?i)(?:^|;)\s*(?:set|reset)\s+(?:session\s+|local\s+)?(?:role\b|session\s+authorization\b|all\b|[a-z_][\w.]*\s*(?:=|\bto\b|\bfrom\s+current\b))`)
)

// SQLTextProblem reports why a string must not appear outside the tenancy package: it sets a session
// or transaction setting. Shared with the .sql file scan.
func SQLTextProblem(s string) string {
	switch {
	case setConfigRe.MatchString(s):
		return "contains set_config SQL text"
	case setStmtRe.MatchString(s):
		return "contains SET/RESET SQL text"
	}
	return ""
}

// TableRef returns a regexp matching a reference to a table in SQL text: after a keyword that takes a
// table, with or without the schema, quoted or not.
func TableRef(qualified string) *regexp.Regexp {
	schema, table, _ := strings.Cut(qualified, ".")
	id := func(s string) string { return `"?` + regexp.QuoteMeta(s) + `"?` }
	return regexp.MustCompile(`(?i)\b(?:from|join|into|update|truncate|table|only|using)\s+(?:only\s+)?(?:` + id(schema) + `\.)?` + id(table) + `\b`)
}

// UnderDir reports whether relDir is dir or inside it.
func UnderDir(relDir, dir string) bool {
	return relDir == dir || strings.HasPrefix(relDir, dir+"/")
}

// New builds the analyzer.
func New(cfg *Config, obs *Observed) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:      "tenancy",
		Doc:       "ADR-0002 T5: tenancy boundary rules",
		FactTypes: []analysis.Fact{(*assertsTypeParams)(nil)},
		Run:       func(p *analysis.Pass) (any, error) { return nil, (&runner{cfg: cfg, obs: obs, pass: p}).run() },
	}
}

type runner struct {
	cfg  *Config
	obs  *Observed
	pass *analysis.Pass
	dir  string // repo-relative directory of the package under analysis
	// registry lookups
	withPlat map[string]bool
	mint     map[string]bool
	jobs     map[string]bool
	globals  []globalRef
	tenantID *types.Named
}

type globalRef struct {
	table string
	re    *regexp.Regexp
	owner string
}

func (r *runner) relDir(pkgPath string) string {
	p := strings.TrimSuffix(pkgPath, "_test")
	p = strings.TrimSuffix(p, " [")
	return strings.TrimPrefix(p, r.cfg.Module+"/")
}

func (r *runner) report(pos token.Pos, rule, msg string) {
	r.pass.Report(analysis.Diagnostic{Pos: pos, Category: rule, Message: rule + ": " + msg})
}

func (r *runner) run() error {
	pass := r.pass
	// The analyzer carries facts, so the driver also runs it on every dependency, the standard library
	// included. Only the module's own packages are judged (the rest has no generic that matters here).
	if pp := strings.TrimSuffix(pass.Pkg.Path(), "_test"); pp != r.cfg.Module && !strings.HasPrefix(pp, r.cfg.Module+"/") {
		return nil
	}
	r.dir = r.relDir(pass.Pkg.Path())
	r.obs.set(r.obs.Packages, r.dir)
	r.withPlat, r.mint, r.jobs = map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range r.cfg.Registry.PlatformPaths {
		if p.WithPlatform {
			r.withPlat[p.Package+"."+p.Function] = true
		}
		if p.MintsTenantID {
			r.mint[p.Package+"."+p.Function] = true
		}
	}
	for _, j := range r.cfg.Registry.PlatformJobs {
		r.jobs[j.Type] = true
	}
	for _, g := range r.cfg.Registry.GlobalTables {
		r.globals = append(r.globals, globalRef{g.Table, TableRef(g.Table), g.Owner})
	}
	r.tenantID = r.findTenantID()
	r.exportAssertionFacts()

	for _, f := range pass.Files {
		file := pass.Fset.File(f.Pos()).Name()
		isTest := strings.HasSuffix(file, "_test.go")
		r.imports(f)
		r.strings(f, isTest)
		r.decls(f, file, isTest)
	}
	if r.dir == r.cfg.TenantDir {
		r.decoders()
	}
	return nil
}

func (r *runner) findTenantID() *types.Named {
	var tp *types.Package
	want := r.cfg.Module + "/" + r.cfg.TenantDir
	if r.pass.Pkg.Path() == want || strings.TrimSuffix(r.pass.Pkg.Path(), "_test") == want {
		tp = r.pass.Pkg
	}
	// Transitively: a package that reaches tenant.ID only through tenanttest imports no tenant package.
	seen := map[*types.Package]bool{}
	var walk func(p *types.Package)
	walk = func(p *types.Package) {
		for _, imp := range p.Imports() {
			if seen[imp] {
				continue
			}
			seen[imp] = true
			if imp.Path() == want {
				tp = imp
			}
			walk(imp)
		}
	}
	walk(r.pass.Pkg)
	if tp == nil {
		return nil
	}
	if tn, ok := tp.Scope().Lookup("ID").(*types.TypeName); ok {
		if n, ok := tn.Type().(*types.Named); ok {
			r.obs.mu.Lock()
			r.obs.TenantType = true
			r.obs.mu.Unlock()
			return n
		}
	}
	return nil
}

func (r *runner) imports(f *ast.File) {
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		switch {
		case strings.HasPrefix(p, "github.com/jackc/") && !UnderDir(r.dir, r.cfg.StoreDir):
			r.report(im.Pos(), RulePgx, "pgx ("+p+") is imported outside the data-access package "+r.cfg.StoreDir)
		case strings.HasPrefix(p, "github.com/riverqueue/") && !UnderDir(r.dir, r.cfg.JobsDir):
			r.report(im.Pos(), RuleRiver, "River ("+p+") is imported outside the job wrapper "+r.cfg.JobsDir)
		}
	}
}

// strings checks every constant string expression once (the outermost one).
func (r *runner) strings(f *ast.File, isTest bool) {
	inReport := UnderDir(r.dir, r.cfg.ReportSQLDir)
	ast.Inspect(f, func(n ast.Node) bool {
		switch n.(type) {
		case *ast.ImportSpec:
			return false
		case *ast.Ident, *ast.SelectorExpr, *ast.Field:
			return true
		}
		e, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		tv, ok := r.pass.TypesInfo.Types[e]
		if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
			return true
		}
		s, err := strconv.Unquote(tv.Value.ExactString())
		if err != nil {
			s = tv.Value.ExactString()
		}
		if r.dir != r.cfg.StoreDir {
			if why := SQLTextProblem(s); why != "" {
				r.report(e.Pos(), RuleSetConfig, "string "+why+" outside the tenancy package "+r.cfg.StoreDir+" (the transaction's tenant is set only by WithTenantTx)")
			}
		}
		if strings.Contains(s, PoolFunction) && !UnderDir(r.dir, r.cfg.FleetSQLDir) {
			r.report(e.Pos(), RulePoolSQL, "SQL names "+PoolFunction+"() outside "+r.cfg.FleetSQLDir+" (F-POOL-1: the trust-anchor reader has one caller)")
		}
		// Test files may read the chain to assert on it; product code reads it through audit.Reader.
		if !isTest && AuditEventRe.MatchString(s) && !UnderDir(r.dir, r.cfg.AuditSQLDir) {
			r.report(e.Pos(), RuleAuditSQL, "SQL names audit_event outside "+r.cfg.AuditSQLDir+" (ADR-0005 rule 11: read the chain through audit.Reader)")
		}
		for _, g := range r.globals {
			bare := strings.Trim(strings.TrimSpace(s), `"`)
			table := g.table[strings.Index(g.table, ".")+1:]
			named := g.re.MatchString(s)
			if inReport && (named || strings.EqualFold(bare, table) || strings.EqualFold(bare, g.table)) {
				r.report(e.Pos(), RuleGlobalSQL, "the report compiler's identifier registry names the registered-global table "+g.table)
			} else if named && !UnderDir(r.dir, g.owner) {
				r.report(e.Pos(), RuleGlobalSQL, "SQL references the registered-global table "+g.table+" outside its owning package "+g.owner)
			}
		}
		return false
	})
}

// funcKey names the enclosing function of a declaration: dir.Func or dir.Recv.Method.
func (r *runner) funcKey(fd *ast.FuncDecl) string {
	name := fd.Name.Name
	if fd.Recv != nil && len(fd.Recv.List) == 1 {
		t := fd.Recv.List[0].Type
		if s, ok := t.(*ast.StarExpr); ok {
			t = s.X
		}
		if ix, ok := t.(*ast.IndexExpr); ok {
			t = ix.X
		}
		if id, ok := t.(*ast.Ident); ok {
			name = id.Name + "." + name
		}
	}
	return r.dir + "." + name
}

func (r *runner) isTenantID(t types.Type) bool {
	if r.tenantID == nil || t == nil {
		return false
	}
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	return types.Identical(t, r.tenantID)
}

func (r *runner) mintAllowed(file string, key string) bool {
	return strings.HasSuffix(file, "_test.go") || UnderDir(r.dir, r.cfg.TenantDir) || UnderDir(r.dir, r.cfg.AuthnDir) ||
		UnderDir(r.dir, r.cfg.JobsDir) || r.mint[key]
}

func (r *runner) decls(f *ast.File, file string, isTest bool) {
	info := r.pass.TypesInfo
	for _, d := range f.Decls {
		fd, isFunc := d.(*ast.FuncDecl)
		key := ""
		if isFunc {
			key = r.funcKey(fd)
			r.obs.set(r.obs.Funcs, key)
		}
		// Job types.
		if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.TYPE && !isTest {
			for _, sp := range gd.Specs {
				ts := sp.(*ast.TypeSpec)
				if obj, ok := info.Defs[ts.Name].(*types.TypeName); ok {
					r.jobType(ts, obj)
				}
			}
		}
		switch {
		case isFunc && fd.Body != nil:
			r.scan(fd.Body, file, key)
		case !isFunc:
			// Package-level var and const initializers run at import time, in no function: they are one
			// pseudo-function so a mint there is judged like any other (it cannot be registered).
			if gd, ok := d.(*ast.GenDecl); ok && (gd.Tok == token.VAR || gd.Tok == token.CONST) {
				r.scan(gd, file, r.dir+".<package-level>")
			}
		}
	}
}

// scan applies the mint and WithPlatform rules to every node under root, which sits in function key.
func (r *runner) scan(root ast.Node, file, key string) {
	info := r.pass.TypesInfo
	storePkg := r.cfg.Module + "/" + r.cfg.StoreDir
	ast.Inspect(root, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if r.isTenantID(info.TypeOf(x)) {
				r.minted(x.Pos(), file, key, "a tenant.ID composite literal")
			}
		case *ast.CallExpr:
			if tv, ok := info.Types[x.Fun]; ok && tv.IsType() && r.isTenantID(tv.Type) && len(x.Args) == 1 {
				r.minted(x.Pos(), file, key, "a conversion to tenant.ID")
			}
		case *ast.IndexExpr:
			if r.isTenantID(info.TypeOf(x.X)) {
				r.minted(x.Pos(), file, key, "an index into tenant.ID bytes")
			}
		case *ast.SliceExpr:
			if r.isTenantID(info.TypeOf(x.X)) {
				r.minted(x.Pos(), file, key, "a slice of tenant.ID bytes")
			}
		case *ast.TypeAssertExpr:
			// x.(T) with T == nil is the `x.(type)` switch guard; its case clauses are judged below.
			if x.Type != nil {
				r.assertion(x.Type, file, key)
			}
		case *ast.TypeSwitchStmt:
			for _, c := range x.Body.List {
				if cc, ok := c.(*ast.CaseClause); ok {
					for _, e := range cc.List {
						r.assertion(e, file, key)
					}
				}
			}
		case *ast.Ident:
			obj := info.Uses[x]
			if obj == nil {
				break
			}
			r.instantiation(x, file, key)
			// Every use of a function, not only a call: `f := tenanttest.Seed; f()` and a method value
			// mint just as the call does.
			if fn, ok := obj.(*types.Func); ok {
				if fn.Name() == "WithPlatform" && fn.Pkg() != nil && fn.Pkg().Path() == storePkg && r.dir != r.cfg.StoreDir {
					r.obs.set(r.obs.WithPlat, key)
					if !r.withPlat[key] {
						r.report(x.Pos(), RuleWithPlat, "WithPlatform used in "+key+", which is not a registered platform path (add it to the exemption registry with a reason)")
					}
				}
				if r.mintingFunc(fn) {
					r.minted(x.Pos(), file, key, "a use of "+fn.Name()+", whose result carries a tenant.ID (a call, or a function or method value)")
				}
			}
			// An exported tenant.ID variable of the tenant tree hands every reader a ready-made ID.
			if v, ok := obj.(*types.Var); ok && !v.IsField() && v.Exported() && v.Pkg() != nil && v.Parent() == v.Pkg().Scope() &&
				r.underTenantTree(v.Pkg()) && r.carriesID(v.Type()) {
				r.minted(x.Pos(), file, key, "a read of the exported variable "+v.Name()+", whose type carries a tenant.ID")
			}
		}
		return true
	})
}

// assertion judges the target type of a type assertion or type-switch case. An interface-typed value
// (any, or an interface without ID-carrying methods) can box a tenant.ID that a static-type check never
// sees; asserting it back out is where product code gets the ID, so it is a mint (T-1433). The target
// is judged by carriesID, so a type containing the ID at any depth, and a type parameter whose
// constraint admits one, count.
func (r *runner) assertion(typeExpr ast.Expr, file, key string) {
	t := r.pass.TypesInfo.TypeOf(typeExpr)
	if t != nil && r.carriesID(t) {
		r.minted(typeExpr.Pos(), file, key, "a type assertion to "+types.TypeString(t, func(p *types.Package) string { return p.Name() })+", which carries a tenant.ID")
	}
}

// assertsTypeParams is the object fact on a generic function or method: the positions of the type
// parameters (of the function, or for a method of the receiver type) that its body type-asserts or
// type-switches to, directly or by handing them to another generic that does. `func cast[T any](x any) T
// { return x.(T) }` is the idiom; the assertion is only a mint where a caller picks a T that carries a
// tenant.ID, so the instantiation is where it is judged (T-1433).
type assertsTypeParams struct{ Idx []int }

func (*assertsTypeParams) AFact()           {}
func (f *assertsTypeParams) String() string { return "assertsTypeParams" + fmt.Sprint(f.Idx) }

// genericFunc is one generic function or method of the package under analysis.
type genericFunc struct {
	fn     *types.Func
	body   *ast.BlockStmt
	params []*types.TypeParam
}

// exportAssertionFacts computes assertsTypeParams for every generic function and method of the package.
// Generics call generics, so it iterates to a fixed point (the facts only grow, so it terminates);
// callees in other packages arrive as facts from the earlier analysis of those packages.
func (r *runner) exportAssertionFacts() {
	info := r.pass.TypesInfo
	var gens []genericFunc
	for _, f := range r.pass.Files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			fn, ok := info.Defs[fd.Name].(*types.Func)
			if !ok {
				continue
			}
			sig := fn.Type().(*types.Signature)
			var ps []*types.TypeParam
			for _, list := range []*types.TypeParamList{sig.RecvTypeParams(), sig.TypeParams()} {
				for i := 0; i < list.Len(); i++ {
					ps = append(ps, list.At(i))
				}
			}
			if len(ps) > 0 {
				gens = append(gens, genericFunc{fn, fd.Body, ps})
			}
		}
	}
	if len(gens) == 0 {
		return
	}
	asserted := map[*types.Func]map[int]bool{}
	for _, g := range gens {
		asserted[g.fn] = map[int]bool{}
	}
	assertedIdx := func(callee *types.Func) []int {
		if m, ok := asserted[callee]; ok {
			var out []int
			for i := range m {
				out = append(out, i)
			}
			return out
		}
		return r.importedAsserts(callee)
	}
	for changed := true; changed; {
		changed = false
		for _, g := range gens {
			pos := map[*types.TypeParam]int{}
			for i, p := range g.params {
				pos[p] = i
			}
			mark := func(t types.Type) {
				for _, p := range typeParamsIn(t, nil) {
					if i, ok := pos[p]; ok && !asserted[g.fn][i] {
						asserted[g.fn][i] = true
						changed = true
					}
				}
			}
			ast.Inspect(g.body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.TypeAssertExpr:
					if x.Type != nil {
						mark(info.TypeOf(x.Type))
					}
				case *ast.TypeSwitchStmt:
					for _, c := range x.Body.List {
						if cc, ok := c.(*ast.CaseClause); ok {
							for _, e := range cc.List {
								mark(info.TypeOf(e))
							}
						}
					}
				case *ast.Ident:
					if callee, targs := r.instance(x); callee != nil {
						for _, i := range assertedIdx(callee) {
							if i < len(targs) {
								mark(targs[i])
							}
						}
					}
					// Instantiating a generic type whose methods assert to its parameter hands the
					// assertion to whoever holds the value, possibly behind an interface (`New[T]() Getter[T]`).
					if tn, targs := r.typeInstance(x); tn != nil {
						for _, i := range typeAsserts(tn, assertedIdx) {
							if i < len(targs) {
								mark(targs[i])
							}
						}
					}
				}
				return true
			})
		}
	}
	for _, g := range gens {
		if m := asserted[g.fn]; len(m) > 0 {
			f := &assertsTypeParams{}
			for i := range g.params {
				if m[i] {
					f.Idx = append(f.Idx, i)
				}
			}
			r.pass.ExportObjectFact(g.fn, f)
		}
	}
}

func (r *runner) importedAsserts(callee *types.Func) []int {
	var f assertsTypeParams
	if r.pass.ImportObjectFact(callee, &f) {
		return f.Idx
	}
	return nil
}

// instance resolves an identifier that uses a generic function, or a method of an instantiated generic
// type, to the generic declaration and the type arguments it was given (inferred ones included).
func (r *runner) instance(id *ast.Ident) (*types.Func, []types.Type) {
	info := r.pass.TypesInfo
	fn, ok := info.Uses[id].(*types.Func)
	if !ok {
		return nil, nil
	}
	list := func(l *types.TypeList) []types.Type {
		out := make([]types.Type, l.Len())
		for i := range out {
			out[i] = l.At(i)
		}
		return out
	}
	if inst, ok := info.Instances[id]; ok {
		return fn.Origin(), list(inst.TypeArgs)
	}
	if recv := fn.Type().(*types.Signature).Recv(); recv != nil {
		rt := recv.Type()
		if p, ok := rt.(*types.Pointer); ok {
			rt = p.Elem()
		}
		if n, ok := rt.(*types.Named); ok && n.TypeArgs().Len() > 0 {
			return fn.Origin(), list(n.TypeArgs())
		}
	}
	return nil, nil
}

// instantiation judges a use of a generic function or method whose body type-asserts to one of its type
// parameters, when the caller picks a type argument that carries a tenant.ID: the generic hands the
// caller an ID boxed in an interface value, which is the assertion mint with the assertion elsewhere.
func (r *runner) instantiation(id *ast.Ident, file, key string) {
	if tn, targs := r.typeInstance(id); tn != nil {
		for _, i := range typeAsserts(tn, r.importedAsserts) {
			if i < len(targs) && r.carriesID(targs[i]) {
				r.minted(id.Pos(), file, key, "a use of the generic type "+tn.Name()+", whose methods type-assert to its type parameter, with "+
					types.TypeString(targs[i], func(p *types.Package) string { return p.Name() })+", which carries a tenant.ID")
				return
			}
		}
	}
	callee, targs := r.instance(id)
	if callee == nil {
		return
	}
	for _, i := range r.importedAsserts(callee) {
		if i < len(targs) && r.carriesID(targs[i]) {
			r.minted(id.Pos(), file, key, "a use of "+callee.Name()+", which type-asserts to its type parameter, with "+
				types.TypeString(targs[i], func(p *types.Package) string { return p.Name() })+", which carries a tenant.ID")
			return
		}
	}
}

// typeInstance resolves an identifier that instantiates a generic named type to the generic type and the
// type arguments it was given.
func (r *runner) typeInstance(id *ast.Ident) (*types.TypeName, []types.Type) {
	tn, ok := r.pass.TypesInfo.Uses[id].(*types.TypeName)
	if !ok {
		return nil, nil
	}
	inst, ok := r.pass.TypesInfo.Instances[id]
	if !ok {
		return nil, nil
	}
	out := make([]types.Type, inst.TypeArgs.Len())
	for i := range out {
		out[i] = inst.TypeArgs.At(i)
	}
	if n, ok := tn.Type().(*types.Named); ok {
		tn = n.Origin().Obj()
	}
	return tn, out
}

// typeAsserts is the set of type-parameter positions of a generic named type that any of its methods
// type-asserts to (the receiver's parameters line up with the type's, in order). lookup gives a method's
// positions: the facts of the method, or the in-progress fixed point.
func typeAsserts(tn *types.TypeName, lookup func(*types.Func) []int) []int {
	n, ok := tn.Type().(*types.Named)
	if !ok {
		return nil
	}
	seen := map[int]bool{}
	var out []int
	for i := 0; i < n.NumMethods(); i++ {
		for _, p := range lookup(n.Method(i)) {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out
}

// typeParamsIn appends every type parameter mentioned by t: through type arguments of named types and
// every composite form. A named type's own declaration is not entered (its parameters are its own).
func typeParamsIn(t types.Type, out []*types.TypeParam) []*types.TypeParam {
	switch u := t.(type) {
	case *types.TypeParam:
		return append(out, u)
	case *types.Alias:
		return typeParamsIn(types.Unalias(u), out)
	case *types.Named:
		for i := 0; i < u.TypeArgs().Len(); i++ {
			out = typeParamsIn(u.TypeArgs().At(i), out)
		}
	case *types.Pointer:
		return typeParamsIn(u.Elem(), out)
	case *types.Slice:
		return typeParamsIn(u.Elem(), out)
	case *types.Array:
		return typeParamsIn(u.Elem(), out)
	case *types.Chan:
		return typeParamsIn(u.Elem(), out)
	case *types.Map:
		return typeParamsIn(u.Elem(), typeParamsIn(u.Key(), out))
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			out = typeParamsIn(u.Field(i).Type(), out)
		}
	case *types.Signature:
		for _, tup := range []*types.Tuple{u.Params(), u.Results()} {
			for i := 0; i < tup.Len(); i++ {
				out = typeParamsIn(tup.At(i).Type(), out)
			}
		}
	case *types.Interface:
		for i := 0; i < u.NumMethods(); i++ {
			out = typeParamsIn(u.Method(i).Type(), out)
		}
	}
	return out
}

// underTenantTree reports whether pkg is the tenant package or one of its subpackages (tenanttest).
func (r *runner) underTenantTree(pkg *types.Package) bool {
	return UnderDir(r.relDir(pkg.Path()), r.cfg.TenantDir)
}

// mintingFunc reports whether fn lives in the tenant tree and has a result that carries a tenant.ID
// (see carriesID).
// Methods of tenant.ID itself (String, IsZero) only transform an ID that already exists.
func (r *runner) mintingFunc(fn *types.Func) bool {
	if r.tenantID == nil || fn.Pkg() == nil || !r.underTenantTree(fn.Pkg()) {
		return false
	}
	sig := fn.Type().(*types.Signature)
	if recv := sig.Recv(); recv != nil && r.isTenantID(recv.Type()) {
		return false
	}
	for i := 0; i < sig.Results().Len(); i++ {
		if r.carriesID(sig.Results().At(i).Type()) {
			return true
		}
	}
	return false
}

// carriesID reports whether a value of type t can hand its holder a tenant.ID: t is the ID (or a
// pointer to it), or is built from one through a pointer, slice, array, map key or element, channel,
// struct field (embedded or not), or the results of a function or interface method. A func-typed
// variable and a func returning a func are therefore judged by what they eventually return.
//
// There is no depth bound: a depth cutoff lets an ID nested a few named structs deep, or a shallow
// field whose type was first reached deep through a sibling, escape. Termination comes from a visited
// set over named types (keyed by their generic origin): every infinite type goes through a named
// type, and go/types rejects instantiation cycles, and the type arguments of an
// instance are judged separately from its generic origin. Only named types are recorded, and a revisit returns false
// because the first visit already reported any ID it found by returning true all the way up.
func (r *runner) carriesID(t types.Type) bool {
	return r.carries(t, map[types.Type]bool{})
}

func (r *runner) carries(t types.Type, seen map[types.Type]bool) bool {
	if t == nil || r.tenantID == nil {
		return false
	}
	if r.isTenantID(t) {
		return true
	}
	switch u := t.(type) {
	case *types.Named:
		targs := u.TypeArgs()
		for i := 0; i < targs.Len(); i++ {
			if r.carries(targs.At(i), seen) {
				return true
			}
		}
		origin := u.Origin()
		if seen[origin] {
			return false
		}
		seen[origin] = true
		return r.carries(origin.Underlying(), seen)
	case *types.Alias:
		return r.carries(types.Unalias(u), seen)
	case *types.TypeParam:
		// A type parameter carries what its constraint admits: `[T interface{ tenant.ID | X }]`, or a
		// method returning one. Its constraint can name the parameter again, so it is recorded.
		if seen[u] {
			return false
		}
		seen[u] = true
		return r.carries(u.Constraint(), seen)
	case *types.Union:
		for i := 0; i < u.Len(); i++ {
			if r.carries(u.Term(i).Type(), seen) {
				return true
			}
		}
	case *types.Pointer:
		return r.carries(u.Elem(), seen)
	case *types.Slice:
		return r.carries(u.Elem(), seen)
	case *types.Array:
		return r.carries(u.Elem(), seen)
	case *types.Chan:
		return r.carries(u.Elem(), seen)
	case *types.Map:
		return r.carries(u.Key(), seen) || r.carries(u.Elem(), seen)
	case *types.Struct:
		for i := 0; i < u.NumFields(); i++ {
			if r.carries(u.Field(i).Type(), seen) {
				return true
			}
		}
	case *types.Signature:
		for i := 0; i < u.Results().Len(); i++ {
			if r.carries(u.Results().At(i).Type(), seen) {
				return true
			}
		}
	case *types.Interface:
		for i := 0; i < u.NumMethods(); i++ {
			if r.carries(u.Method(i).Type(), seen) {
				return true
			}
		}
		for i := 0; i < u.NumEmbeddeds(); i++ {
			if r.carries(u.EmbeddedType(i), seen) {
				return true
			}
		}
	}
	return false
}

func (r *runner) minted(pos token.Pos, file, key, what string) {
	r.obs.set(r.obs.Mints, key)
	if !r.mintAllowed(file, key) {
		r.report(pos, RuleMint, what+" outside the packages allowed to mint a tenant ID (authn, the job wrapper, registered platform paths, tests; ADR-0002 rule 5)")
	}
}

// jobType flags a job type (a type with a Kind() string method) that carries no tenant.
func (r *runner) jobType(ts *ast.TypeSpec, obj *types.TypeName) {
	named, ok := obj.Type().(*types.Named)
	if !ok || !strings.HasPrefix(r.dir, "internal/") {
		return
	}
	hasKind := false
	for _, t := range []types.Type{named, types.NewPointer(named)} {
		ms := types.NewMethodSet(t)
		if sel := ms.Lookup(obj.Pkg(), "Kind"); sel != nil {
			if sig, ok := sel.Type().(*types.Signature); ok && sig.Params().Len() == 0 && sig.Results().Len() == 1 {
				if b, ok := sig.Results().At(0).Type().(*types.Basic); ok && b.Kind() == types.String {
					hasKind = true
				}
			}
		}
	}
	if !hasKind {
		return
	}
	key := r.dir + "." + ts.Name.Name
	r.obs.set(r.obs.JobTypes, key)
	if r.jobs[key] || r.carriesTenant(named.Underlying(), 0) {
		return
	}
	r.report(ts.Pos(), RuleJob, "job type "+key+" has a Kind method but no tenant.ID field, and is not a registered platform job")
}

func (r *runner) carriesTenant(t types.Type, depth int) bool {
	if depth > 3 {
		return false
	}
	st, ok := t.(*types.Struct)
	if !ok {
		return false
	}
	for i := 0; i < st.NumFields(); i++ {
		ft := st.Field(i).Type()
		if r.isTenantID(ft) {
			return true
		}
		if n, ok := ft.(*types.Named); ok && st.Field(i).Embedded() && r.carriesTenant(n.Underlying(), depth+1) {
			return true
		}
	}
	return false
}

// decoders: tenant.ID must not decode itself, or any package could mint one with json.Unmarshal,
// sql.Scan, flag.Value or an encoding interface.
func (r *runner) decoders() {
	if r.tenantID == nil {
		return
	}
	forbidden := map[string]bool{"UnmarshalJSON": true, "UnmarshalText": true, "UnmarshalBinary": true, "UnmarshalYAML": true, "Scan": true, "Set": true, "DecodeValue": true}
	ms := types.NewMethodSet(types.NewPointer(r.tenantID))
	var names []string
	for i := 0; i < ms.Len(); i++ {
		if forbidden[ms.At(i).Obj().Name()] {
			names = append(names, ms.At(i).Obj().Name())
		}
	}
	sort.Strings(names)
	for _, n := range names {
		obj := ms.Lookup(r.tenantID.Obj().Pkg(), n)
		r.report(obj.Obj().Pos(), RuleIDDecoders, "tenant.ID has a "+n+" method: it would let any package mint a tenant ID by decoding input (ADR-0002 rule 5)")
	}
}

// Dir is exported for the driver: the repo-relative directory of an import path.
func Dir(module, pkgPath string) string {
	return strings.TrimPrefix(path.Clean(strings.TrimSuffix(pkgPath, "_test")), module+"/")
}
