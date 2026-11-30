package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"

	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/tools/analyzers/policy"
	"github.com/skenzeriq/activediq/tools/fitness/safeprim/scan"
)

// O3 (ADR-0005 rule 10, "The O3 rule"): configuration writes. A SQL write to a table classed `config`
// (owners.ClassOf) needs a guarded root: an exported function that takes a step.Step and writes only
// in its Tx() (a), a `system` row of o3-writers.json (b), or an unexported helper called only from
// guarded functions of its package (c). A `convert` row is a pending baseline entry, printed as
// pending and never a pass. The rows of the widening categories must equal the ADR's `o3-widening`
// block. A migration function, DO block or trigger body that writes a config table fails.
//
// The write sites are found with go/types (constant SQL folded), per ship target, non-test code under
// internal/ and cmd/ with the default build constraints. A site whose SQL cannot be folded fails.

// O3WritersFile is the allow-list, relative to the repository root.
const O3WritersFile = "tools/fitness/operation/o3-writers.json"

const (
	o3Open  = "```o3-widening"
	o3Close = "```"
)

var (
	o3FuncRe   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)
	o3TicketRe = regexp.MustCompile(`^T-[0-9]+$`)
)

// o3Row is one writers[] row of the allow-list.
type o3Row struct {
	Package     string    `json:"package"`
	Function    string    `json:"function"`
	Tables      []string  `json:"tables"`
	Disposition string    `json:"disposition"`
	Ticket      string    `json:"ticket"`
	Reason      string    `json:"reason"`
	Category    string    `json:"category"`
	Callers     *[]string `json:"callers"`
}

func (r o3Row) key() string { return r.Package + "." + r.Function }

type o3File struct {
	About      string            `json:"about"`
	ADR        string            `json:"adr"`
	Categories map[string]string `json:"categories"`
	Widening   []string          `json:"widening_categories"`
	Writers    []o3Row           `json:"writers"`
}

// O3Report is what a run prints.
type O3Report struct {
	Sites        int      // SQL write sites to config tables
	Roots        int      // distinct (root, table) pairs
	Guarded      int      // pairs guarded by a step.Step (a) or a system row (b)
	System       int      // system rows
	Pending      []string // convert rows still pending: "<pkg> <func> [tables] (ticket)"
	PendingPairs int      // (root, table) pairs those rows cover
}

// o3Opts are the seams the tests use. The defaults are the real class map and the ship targets.
type o3Opts struct {
	ClassOf func(string) (owners.Class, bool)
	Targets []scan.Target
}

func defaultO3Opts() o3Opts {
	return o3Opts{ClassOf: owners.ClassOf, Targets: scan.Targets}
}

// CheckO3 runs O3 under root against the ADR file adr (relative to root).
func CheckO3(root, adr string) ([]Violation, O3Report, error) {
	return checkO3(root, adr, defaultO3Opts())
}

// --- SQL ---------------------------------------------------------------------------------------

const o3Ident = `(?:"?public"?\s*\.\s*)?"?([a-z_][a-z0-9_]*)"?`

var o3Writes = []*regexp.Regexp{
	regexp.MustCompile(`(?is)\binsert\s+into\s+(?:only\s+)?` + o3Ident),
	regexp.MustCompile(`(?is)\bupdate\s+(?:only\s+)?` + o3Ident),
	regexp.MustCompile(`(?is)\bdelete\s+from\s+(?:only\s+)?` + o3Ident),
	regexp.MustCompile(`(?is)\bmerge\s+into\s+(?:only\s+)?` + o3Ident),
	regexp.MustCompile(`(?is)\bcopy\s+` + o3Ident + `[^;]*?\bfrom\b`),
}

// o3NotTables are the words that can follow UPDATE without naming a table (`DO UPDATE SET`,
// `FOR UPDATE OF`, `FOR UPDATE SKIP LOCKED`, `FOR NO KEY UPDATE`).
var o3NotTables = map[string]bool{"set": true, "of": true, "skip": true, "nowait": true}

var (
	o3Truncate  = regexp.MustCompile(`(?is)\btruncate\s+(?:table\s+)?(?:only\s+)?((?:(?:"?public"?\s*\.\s*)?"?[a-z_][a-z0-9_]*"?\s*,\s*)*(?:"?public"?\s*\.\s*)?"?[a-z_][a-z0-9_]*"?)`)
	o3IdentOnly = regexp.MustCompile(`(?is)(?:"?public"?\s*\.\s*)?"?([a-z_][a-z0-9_]*)"?`)
	o3LineCmt   = regexp.MustCompile(`--[^\n]*`)
	o3AfterLine = regexp.MustCompile(`^-- after: (?:VACUUM(?: \(ANALYZE\))?|ANALYZE) [a-z_][a-z0-9_]*(?:\.[a-z_][a-z0-9_]*)?\s*$`)
	o3BlockCmt  = regexp.MustCompile(`(?s)/\*.*?\*/`)
	o3Literal   = regexp.MustCompile(`'(?:[^']|'')*'`)
)

// sqlWrites returns the tables the SQL text writes (INSERT, UPDATE, DELETE, MERGE, COPY … FROM,
// TRUNCATE; also inside a CTE or an ON CONFLICT … DO UPDATE), with comments and string literals
// removed so text in them is not read as a statement.
func sqlWrites(sql string) map[string]bool {
	sql = o3BlockCmt.ReplaceAllString(sql, " ")
	sql = o3LineCmt.ReplaceAllString(sql, " ")
	sql = o3Literal.ReplaceAllString(sql, "''")
	out := map[string]bool{}
	for _, re := range o3Writes {
		for _, m := range re.FindAllStringSubmatch(sql, -1) {
			t := strings.ToLower(m[1])
			if o3NotTables[t] {
				continue
			}
			out[t] = true
		}
	}
	for _, m := range o3Truncate.FindAllStringSubmatch(sql, -1) {
		for _, part := range strings.Split(m[1], ",") {
			if im := o3IdentOnly.FindStringSubmatch(strings.TrimSpace(part)); im != nil {
				out[strings.ToLower(im[1])] = true
			}
		}
	}
	return out
}

func (o o3Opts) configTables(sql string) []string {
	var out []string
	for t := range sqlWrites(sql) {
		if c, ok := o.ClassOf(t); ok && c == owners.Config {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

// --- analysis of one target --------------------------------------------------------------------

type o3Ref struct {
	from  string // referrer function key; "" for a package-level initialiser
	call  bool   // a direct call
	pos   string
	pkg   string // referrer package (relative)
	inVar bool
}

type o3Fn struct {
	key      string
	pkg      string
	exported bool
	stepOK   bool // guard (a)
}

type o3Site struct {
	fn     string
	tables []string
	pos    string
}

type o3Target struct {
	fns     map[string]*o3Fn
	refs    map[string][]o3Ref // callee key -> references
	sites   []o3Site
	unfold  []Violation
	modPath string
}

func o3Load(absRoot string, t scan.Target) ([]*packages.Package, string, error) {
	cfg := &packages.Config{
		Env: append(os.Environ(), "GOOS="+t.GOOS, "GOARCH="+t.GOARCH, "CGO_ENABLED=0"),
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports | packages.NeedTypes |
			packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo | packages.NeedDeps | packages.NeedModule,
		Dir: absRoot,
	}
	if len(t.Tags) > 0 {
		cfg.BuildFlags = []string{"-tags=" + strings.Join(t.Tags, ",")}
	}
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, "", fmt.Errorf("O3: loading packages for GOOS=%s: %w", t.GOOS, err)
	}
	var use []*packages.Package
	var loadErr error
	mod := ""
	packages.Visit(pkgs, func(p *packages.Package) bool { return p.Module != nil && p.Module.Main }, func(p *packages.Package) {
		if p.Module == nil || !p.Module.Main {
			return
		}
		mod = p.Module.Path
		if len(p.Errors) > 0 && loadErr == nil {
			loadErr = fmt.Errorf("O3: package %s does not type-check (build first): %v", p.PkgPath, p.Errors[0])
		}
		use = append(use, p)
	})
	if loadErr != nil {
		return nil, "", loadErr
	}
	return use, mod, nil
}

func relPkg(mod, p string) string {
	return strings.TrimPrefix(strings.TrimPrefix(p, mod), "/")
}

func o3InScope(rel string) bool {
	return rel == "internal" || rel == "cmd" || strings.HasPrefix(rel, "internal/") || strings.HasPrefix(rel, "cmd/")
}

func recvName(t types.Type) string {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	if n, ok := t.(*types.Named); ok {
		return n.Obj().Name()
	}
	return ""
}

func fnKey(mod string, fn *types.Func) string {
	fn = fn.Origin()
	if fn.Pkg() == nil {
		return ""
	}
	rel := relPkg(mod, fn.Pkg().Path())
	if sig, _ := fn.Type().(*types.Signature); sig != nil && sig.Recv() != nil {
		return rel + "." + recvName(sig.Recv().Type()) + "." + fn.Name()
	}
	return rel + "." + fn.Name()
}

func declKey(mod string, pkg *packages.Package, fd *ast.FuncDecl) string {
	if obj, ok := pkg.TypesInfo.Defs[fd.Name].(*types.Func); ok {
		return fnKey(mod, obj)
	}
	return ""
}

// isNamedIn reports whether t (or *t) is the named type name declared in the module package rel.
func isNamedIn(mod string, t types.Type, rel, name string) bool {
	t = types.Unalias(t)
	if p, ok := t.(*types.Pointer); ok {
		t = types.Unalias(p.Elem())
	}
	n, ok := t.(*types.Named)
	if !ok || n.Obj().Name() != name || n.Obj().Pkg() == nil {
		return false
	}
	return relPkg(mod, n.Obj().Pkg().Path()) == rel
}

const (
	o3StepPkg  = "internal/platform/operation/step"
	o3StorePkg = "internal/platform/store"
)

var o3SQLMethods = map[string]bool{
	"Exec": true, "ExecContext": true, "Query": true, "QueryContext": true, "QueryRow": true, "QueryRowContext": true,
	"Queue": true, "Prepare": true, "PrepareContext": true, "CopyFrom": true,
}

// o3Driverish mirrors the sqlconst pass: pgx and database/sql receivers, and the project's access
// types, judged by a string parameter.
func o3Driverish(fn *types.Func) bool {
	sig, _ := fn.Type().(*types.Signature)
	if sig == nil || sig.Recv() == nil {
		return false
	}
	if fn.Pkg() != nil {
		switch fn.Pkg().Path() {
		case "database/sql", "github.com/jackc/pgx/v5", "github.com/jackc/pgx/v5/pgxpool", "github.com/jackc/pgx/v5/pgconn":
			return true
		}
	}
	switch recvName(sig.Recv().Type()) {
	case "DBTX", "Tx", "Conn", "Pool", "DB", "Batch", "Querier", "Queryer", "Execer":
		if fn.Name() == "CopyFrom" {
			return true
		}
		for i := 0; i < sig.Params().Len(); i++ {
			if b, ok := sig.Params().At(i).Type().Underlying().(*types.Basic); ok && b.Info()&types.IsString != 0 {
				return true
			}
		}
	}
	return false
}

func isCompiledSQLType(mod string, t types.Type) bool {
	return isNamedIn(mod, t, o3StorePkg+"/reportsql", "CompiledSQL")
}

// callee resolves the called function of a call expression, or nil.
func callee(info *types.Info, call *ast.CallExpr) *types.Func {
	fun := ast.Unparen(call.Fun)
	for {
		switch v := fun.(type) {
		case *ast.IndexExpr:
			fun = ast.Unparen(v.X)
			continue
		case *ast.IndexListExpr:
			fun = ast.Unparen(v.X)
			continue
		}
		break
	}
	var id *ast.Ident
	switch v := fun.(type) {
	case *ast.Ident:
		id = v
	case *ast.SelectorExpr:
		id = v.Sel
	}
	if id == nil {
		return nil
	}
	fn, _ := info.Uses[id].(*types.Func)
	return fn
}

func receiverExpr(call *ast.CallExpr) ast.Expr {
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		return sel.X
	}
	return nil
}

// o3Decl holds what guard (a) needs from one function declaration.
type o3Decl struct {
	stepParams map[types.Object]bool
	hasStep    bool
	badParam   bool // a store.Tx or *store.DB parameter
	usesDB     bool // calls a store.DB method
	badTx      bool // writes in, or hands on, a transaction that is not Step.Tx()
	assigns    map[types.Object][]ast.Expr
}

func newDecl(mod string, pkg *packages.Package, fd *ast.FuncDecl) *o3Decl {
	d := &o3Decl{stepParams: map[types.Object]bool{}, assigns: map[types.Object][]ast.Expr{}}
	info := pkg.TypesInfo
	if fd.Type.Params != nil {
		for _, f := range fd.Type.Params.List {
			t := info.TypeOf(f.Type)
			if t == nil {
				continue
			}
			if isNamedIn(mod, t, o3StepPkg, "Step") {
				if _, isPtr := types.Unalias(t).(*types.Pointer); !isPtr {
					d.hasStep = true
					for _, n := range f.Names {
						if o := info.Defs[n]; o != nil {
							d.stepParams[o] = true
						}
					}
				}
			}
			if isNamedIn(mod, t, o3StorePkg, "Tx") || isNamedIn(mod, t, o3StorePkg, "DB") {
				d.badParam = true
			}
		}
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.AssignStmt:
			for i, l := range v.Lhs {
				id, ok := ast.Unparen(l).(*ast.Ident)
				if !ok {
					continue
				}
				obj := info.Defs[id]
				if obj == nil {
					obj = info.Uses[id]
				}
				if obj == nil {
					continue
				}
				if len(v.Lhs) == len(v.Rhs) {
					d.assigns[obj] = append(d.assigns[obj], v.Rhs[i])
				} else {
					d.assigns[obj] = append(d.assigns[obj], nil)
				}
			}
		case *ast.ValueSpec:
			for i, id := range v.Names {
				obj := info.Defs[id]
				if obj == nil || i >= len(v.Values) {
					continue
				}
				if len(v.Names) == len(v.Values) {
					d.assigns[obj] = append(d.assigns[obj], v.Values[i])
				} else {
					d.assigns[obj] = append(d.assigns[obj], nil)
				}
			}
		case *ast.UnaryExpr:
			// &tx: the local can be reassigned through the pointer.
			if v.Op == token.AND {
				if id, ok := ast.Unparen(v.X).(*ast.Ident); ok {
					if obj := info.Uses[id]; obj != nil {
						d.assigns[obj] = append(d.assigns[obj], nil)
					}
				}
			}
		case *ast.CallExpr:
			if fn := callee(info, v); fn != nil {
				if sig, _ := fn.Type().(*types.Signature); sig != nil && sig.Recv() != nil && isNamedIn(mod, sig.Recv().Type(), o3StorePkg, "DB") {
					d.usesDB = true
				}
			}
		}
		return true
	})
	return d
}

// stepTx reports whether e is the Tx() of this declaration's step.Step parameter, or a local assigned
// only from it.
func (d *o3Decl) stepTx(mod string, info *types.Info, e ast.Expr, depth int) bool {
	e = ast.Unparen(e)
	if depth > 4 {
		return false
	}
	switch v := e.(type) {
	case *ast.CallExpr:
		sel, ok := ast.Unparen(v.Fun).(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Tx" || len(v.Args) != 0 {
			return false
		}
		fn, _ := info.Uses[sel.Sel].(*types.Func)
		if fn == nil {
			return false
		}
		sig, _ := fn.Type().(*types.Signature)
		if sig == nil || sig.Recv() == nil || !isNamedIn(mod, sig.Recv().Type(), o3StepPkg, "Step") {
			return false
		}
		id, ok := ast.Unparen(sel.X).(*ast.Ident)
		return ok && d.stepParams[info.Uses[id]]
	case *ast.Ident:
		obj := info.Uses[v]
		as := d.assigns[obj]
		if obj == nil || len(as) == 0 || d.stepParams[obj] {
			return false
		}
		for _, rhs := range as {
			if rhs == nil || !d.stepTx(mod, info, rhs, depth+1) {
				return false
			}
		}
		return true
	}
	return false
}

// forwardsSQL reports a listed store wrapper whose method passes its own SQL parameter on.
func forwardsSQL(info *types.Info, mod string, pkg *packages.Package, fd *ast.FuncDecl, fn *types.Func, arg ast.Expr) bool {
	if fd == nil || fd.Recv == nil || fd.Name.Name != fn.Name() || len(fd.Recv.List) != 1 {
		return false
	}
	rt := fd.Recv.List[0].Type
	if st, ok := ast.Unparen(rt).(*ast.StarExpr); ok {
		rt = st.X
	}
	rid, ok := ast.Unparen(rt).(*ast.Ident)
	if !ok || !policy.IsSQLForwarder(relPkg(mod, pkg.PkgPath), rid.Name) {
		return false
	}
	id, ok := ast.Unparen(arg).(*ast.Ident)
	if !ok {
		return false
	}
	obj := info.Uses[id]
	if obj == nil || fd.Type.Params == nil || obj.Pos() < fd.Type.Params.Pos() || obj.Pos() > fd.Type.Params.End() {
		return false
	}
	assigned := false
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		if as, ok := n.(*ast.AssignStmt); ok {
			for _, l := range as.Lhs {
				if li, ok := ast.Unparen(l).(*ast.Ident); ok && info.Uses[li] == obj {
					assigned = true
				}
			}
		}
		return !assigned
	})
	return !assigned
}

func foldString(info *types.Info, e ast.Expr) (string, bool) {
	tv, ok := info.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

// copyTable folds the table of a CopyFrom call: the last element of a pgx.Identifier literal.
func copyTable(info *types.Info, call *ast.CallExpr) (string, bool) {
	if len(call.Args) < 2 {
		return "", false
	}
	cl, ok := ast.Unparen(call.Args[1]).(*ast.CompositeLit)
	if !ok || len(cl.Elts) == 0 {
		return "", false
	}
	return foldString(info, cl.Elts[len(cl.Elts)-1])
}

func analyzeO3Target(absRoot string, t scan.Target, opt o3Opts) (*o3Target, error) {
	pkgs, mod, err := o3Load(absRoot, t)
	if err != nil {
		return nil, err
	}
	out := &o3Target{fns: map[string]*o3Fn{}, refs: map[string][]o3Ref{}, modPath: mod}
	pos := func(pkg *packages.Package, p token.Pos) string {
		pp := pkg.Fset.Position(p)
		rel, err := filepath.Rel(absRoot, pp.Filename)
		if err != nil {
			rel = pp.Filename
		}
		return fmt.Sprintf("%s:%d", filepath.ToSlash(rel), pp.Line)
	}
	type pending struct {
		pkg *packages.Package
		fd  *ast.FuncDecl
		key string
		dc  *o3Decl
	}
	var decls []pending
	// Pass 1: the declarations.
	for _, p := range pkgs {
		rel := relPkg(mod, p.PkgPath)
		if !o3InScope(rel) || strings.HasSuffix(p.ID, ".test") || policy.IsTestSupport(rel) {
			continue
		}
		for i, f := range p.Syntax {
			if i < len(p.CompiledGoFiles) && strings.HasSuffix(p.CompiledGoFiles[i], "_test.go") {
				continue
			}
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil {
					continue
				}
				key := declKey(mod, p, fd)
				if key == "" {
					continue
				}
				dc := newDecl(mod, p, fd)
				out.fns[key] = &o3Fn{key: key, pkg: rel, exported: fd.Name.IsExported()}
				decls = append(decls, pending{p, fd, key, dc})
			}
		}
	}
	// Pass 2: references, write sites, guard (a).
	walk := func(p *packages.Package, root ast.Node, from string, fd *ast.FuncDecl, dc *o3Decl) {
		info := p.TypesInfo
		rel := relPkg(mod, p.PkgPath)
		callPos := map[*ast.Ident]bool{}
		ast.Inspect(root, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.CallExpr:
				fun := ast.Unparen(v.Fun)
				for {
					switch w := fun.(type) {
					case *ast.IndexExpr:
						fun = ast.Unparen(w.X)
						continue
					case *ast.IndexListExpr:
						fun = ast.Unparen(w.X)
						continue
					}
					break
				}
				switch w := fun.(type) {
				case *ast.Ident:
					callPos[w] = true
				case *ast.SelectorExpr:
					callPos[w.Sel] = true
				}
				fn := callee(info, v)
				if fn != nil && o3SQLMethods[fn.Name()] && o3Driverish(fn) {
					o3Site1(out, opt, p, pos, mod, info, v, fn, from, fd, dc)
				}
				if dc != nil {
					for _, a := range v.Args {
						if tt := info.TypeOf(a); tt != nil && isNamedIn(mod, tt, o3StorePkg, "Tx") && !dc.stepTx(mod, info, a, 0) {
							dc.badTx = true
						}
					}
				}
			case *ast.Ident:
				if fn, ok := info.Uses[v].(*types.Func); ok {
					k := fnKey(mod, fn)
					if k != "" && k != from {
						out.refs[k] = append(out.refs[k], o3Ref{from: from, call: callPos[v], pos: pos(p, v.Pos()), pkg: rel, inVar: from == ""})
					}
				}
			}
			return true
		})
	}
	for _, d := range decls {
		walk(d.pkg, d.fd.Body, d.key, d.fd, d.dc)
		fn := out.fns[d.key]
		fn.stepOK = d.dc.hasStep && !d.dc.badParam && !d.dc.usesDB && !d.dc.badTx
	}
	// Package-level initialisers: a reference there has no calling function.
	for _, p := range pkgs {
		rel := relPkg(mod, p.PkgPath)
		if !o3InScope(rel) || strings.HasSuffix(p.ID, ".test") || policy.IsTestSupport(rel) {
			continue
		}
		for i, f := range p.Syntax {
			if i < len(p.CompiledGoFiles) && strings.HasSuffix(p.CompiledGoFiles[i], "_test.go") {
				continue
			}
			for _, d := range f.Decls {
				if gd, ok := d.(*ast.GenDecl); ok && gd.Tok == token.VAR {
					walk(p, gd, "", nil, nil)
				}
			}
		}
	}
	return out, nil
}

// o3Site1 handles one SQL call: it folds the SQL, records a config-table write, and feeds guard (a).
func o3Site1(out *o3Target, opt o3Opts, p *packages.Package, pos func(*packages.Package, token.Pos) string, mod string,
	info *types.Info, call *ast.CallExpr, fn *types.Func, from string, fd *ast.FuncDecl, dc *o3Decl) {
	where := pos(p, call.Pos())
	sig := fn.Type().(*types.Signature)
	var tables []string
	if fn.Name() == "CopyFrom" {
		tbl, ok := copyTable(info, call)
		if !ok {
			out.unfold = append(out.unfold, Violation{Check: "O3", Pos: where, Msg: "the table of this CopyFrom is not a compile-time constant, so O3 cannot tell whether it writes a configuration table"})
			return
		}
		if c, ok := opt.ClassOf(strings.ToLower(tbl)); ok && c == owners.Config {
			tables = []string{strings.ToLower(tbl)}
		}
	} else {
		var arg ast.Expr
		for i := 0; i < sig.Params().Len() && i < len(call.Args); i++ {
			if b, ok := sig.Params().At(i).Type().Underlying().(*types.Basic); ok && b.Info()&types.IsString != 0 {
				arg = call.Args[i]
				break
			}
		}
		if arg == nil {
			return
		}
		sql, ok := foldString(info, arg)
		if !ok {
			if tt := info.TypeOf(arg); tt != nil && isCompiledSQLType(mod, tt) {
				return
			}
			if c, ok := ast.Unparen(arg).(*ast.CallExpr); ok && len(c.Args) == 1 {
				if tv, ok := info.Types[c.Fun]; ok && tv.IsType() && isCompiledSQLType(mod, info.TypeOf(c.Args[0])) {
					return
				}
			}
			if forwardsSQL(info, mod, p, fd, fn, arg) {
				return
			}
			// The listed migration applier runs the embedded migration files; what they write is judged
			// by checkO3Migrations, which reads those files.
			if fn.Name() == "Exec" && fd != nil && fd.Recv == nil && policy.IsMigrationApplier(relPkg(mod, p.PkgPath), fd.Name.Name) && policy.IsMigrationScript(info, arg) {
				return
			}
			out.unfold = append(out.unfold, Violation{Check: "O3", Pos: pos(p, arg.Pos()), Msg: "the SQL argument of " + fn.Name() + " is not a constant O3 can fold (nor a reportsql.CompiledSQL): it cannot tell whether it writes a configuration table"})
			return
		}
		tables = opt.configTables(sql)
	}
	if len(tables) == 0 {
		return
	}
	out.sites = append(out.sites, o3Site{fn: from, tables: tables, pos: where})
	if dc != nil {
		recv := receiverExpr(call)
		if recv == nil || !dc.stepTx(mod, info, recv, 0) {
			dc.badTx = true
		}
	}
}

// --- evaluation --------------------------------------------------------------------------------

type o3Result struct {
	violations []Violation
	report     O3Report
}

// rootKey is a (function, table) pair.
type rootKey struct{ fn, table string }

func (o *o3Target) exportedFn(k string) bool { f := o.fns[k]; return f != nil && f.exported }

// evalTarget returns, per (root, table): whether it is guarded, a position, and the set of (row
// function, table) pairs seen as roots, and the references to every function.
type o3Eval struct {
	roots    map[rootKey]*o3RootInfo
	rowRoots map[rootKey]bool
	sites    int
	refs     map[string][]o3Ref
	unfold   []Violation
}

type o3RootInfo struct {
	guarded bool
	pos     string
}

func evalO3Target(tg *o3Target, rows map[string]*o3Row) *o3Eval {
	ev := &o3Eval{roots: map[rootKey]*o3RootInfo{}, rowRoots: map[rootKey]bool{}, refs: tg.refs, unfold: tg.unfold, sites: len(tg.sites)}
	isRow := func(fn, table string) bool {
		r := rows[fn]
		if r == nil || r.Disposition != "system" {
			return false
		}
		for _, t := range r.Tables {
			if t == table {
				return true
			}
		}
		return false
	}
	// refsOf: references to f from other functions. A reference outside a function or by value is "loose".
	callers := func(f string) (fns []string, loose bool) {
		seen := map[string]bool{}
		for _, r := range tg.refs[f] {
			if r.inVar || !r.call {
				loose = true
				continue
			}
			if !seen[r.from] {
				seen[r.from] = true
				fns = append(fns, r.from)
			}
		}
		return fns, loose
	}
	// sameCallers reports that every reference to f is a direct call from f's own package.
	guardedSets := map[string]map[string]bool{}
	guardedFor := func(table string) map[string]bool {
		if g, ok := guardedSets[table]; ok {
			return g
		}
		g := map[string]bool{}
		for k, f := range tg.fns {
			if f.stepOK || isRow(k, table) {
				g[k] = true
			}
		}
		for changed := true; changed; {
			changed = false
			for k, f := range tg.fns {
				if g[k] || f.exported {
					continue
				}
				cs, loose := callers(k)
				if loose || len(cs) == 0 {
					continue
				}
				all := true
				for _, c := range cs {
					cf := tg.fns[c]
					if cf == nil || cf.pkg != f.pkg || !g[c] {
						all = false
						break
					}
				}
				if all {
					g[k] = true
					changed = true
				}
			}
		}
		guardedSets[table] = g
		return g
	}
	var rootsOf func(f, table string, seen map[string]bool) []string
	rootsOf = func(f, table string, seen map[string]bool) []string {
		if seen[f] {
			return nil
		}
		seen[f] = true
		fn := tg.fns[f]
		cs, loose := callers(f)
		if fn == nil || isRow(f, table) || fn.exported || loose || len(cs) == 0 {
			return []string{f}
		}
		var out []string
		for _, c := range cs {
			out = append(out, rootsOf(c, table, seen)...)
		}
		if len(out) == 0 {
			return []string{f} // a cycle with no entry: the function itself is the root
		}
		return out
	}
	// A call from a listed, exported function of a system row's own package to that row is a write of
	// the row's tables by the caller: the owning package cannot re-export a system writer, so the
	// caller needs a Step, a system row of its own or a pending convert row. (A row whose callers
	// are "*" lists none: it only reduces access.)
	sites := append([]o3Site(nil), tg.sites...)
	for callee, rs := range tg.refs {
		row := rows[callee]
		if row == nil || row.Disposition != "system" {
			continue
		}
		listed := map[string]bool{}
		if row.Callers != nil {
			for _, c := range *row.Callers {
				listed[c] = true
			}
		}
		for _, r := range rs {
			if f := tg.fns[r.from]; r.from != "" && f != nil && f.exported && f.pkg == row.Package && listed[r.from] {
				sites = append(sites, o3Site{fn: r.from, tables: row.Tables, pos: r.pos})
			}
		}
	}
	for _, s := range sites {
		for _, table := range s.tables {
			for _, r := range rootsOf(s.fn, table, map[string]bool{}) {
				k := rootKey{r, table}
				if isRow(r, table) {
					ev.rowRoots[k] = true
				}
				g := guardedFor(table)[r]
				if info, ok := ev.roots[k]; ok {
					info.guarded = info.guarded && g
				} else {
					ev.roots[k] = &o3RootInfo{guarded: g, pos: s.pos}
				}
			}
		}
	}
	return ev
}

func checkO3(root, adr string, opt o3Opts) ([]Violation, O3Report, error) {
	var rep O3Report
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return nil, rep, nil
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, rep, err
	}
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = r
	}
	var out []Violation
	file, rows, rowViol, err := loadO3Writers(absRoot, opt)
	if err != nil {
		return nil, rep, err
	}
	out = append(out, rowViol...)
	wv, err := checkO3Widening(absRoot, adr, file, rows)
	if err != nil {
		return nil, rep, err
	}
	out = append(out, wv...)
	byKey := map[string]*o3Row{}
	for i := range rows {
		byKey[rows[i].key()] = &rows[i]
	}
	mv, err := checkO3Migrations(absRoot, opt)
	if err != nil {
		return nil, rep, err
	}
	out = append(out, mv...)

	// Analyse every ship target and merge: a root is unguarded if it is unguarded on any target.
	roots := map[rootKey]*o3RootInfo{}
	rowRoots := map[rootKey]bool{}
	refs := map[string]map[string]o3Ref{}
	seenV := map[string]bool{}
	sites := 0
	for i, t := range opt.Targets {
		tg, err := analyzeO3Target(absRoot, t, opt)
		if err != nil {
			return nil, rep, err
		}
		ev := evalO3Target(tg, byKey)
		if i == 0 || ev.sites > sites {
			sites = ev.sites
		}
		for _, v := range ev.unfold {
			if k := v.Pos + v.Msg; !seenV[k] {
				seenV[k] = true
				out = append(out, v)
			}
		}
		for k, info := range ev.roots {
			if m, ok := roots[k]; ok {
				m.guarded = m.guarded && info.guarded
			} else {
				c := *info
				roots[k] = &c
			}
		}
		for k := range ev.rowRoots {
			rowRoots[k] = true
		}
		for callee, rs := range ev.refs {
			if byKey[callee] == nil {
				continue
			}
			m := refs[callee]
			if m == nil {
				m = map[string]o3Ref{}
				refs[callee] = m
			}
			for _, r := range rs {
				m[r.from+"@"+r.pos] = r
			}
		}
	}
	rep.Sites = sites
	rep.Roots = len(roots)

	// Unguarded roots against the convert rows.
	convert := map[rootKey]*o3Row{}
	for i := range rows {
		r := &rows[i]
		if r.Disposition == "convert" {
			for _, t := range r.Tables {
				convert[rootKey{r.key(), t}] = r
			}
		}
	}
	var keys []rootKey
	for k := range roots {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].fn != keys[j].fn {
			return keys[i].fn < keys[j].fn
		}
		return keys[i].table < keys[j].table
	})
	pendingSeen := map[string]bool{}
	for _, k := range keys {
		info := roots[k]
		if info.guarded {
			rep.Guarded++
			if r := convert[k]; r != nil {
				out = append(out, Violation{Check: "O3", Pos: o3RowPos(root, r), Msg: fmt.Sprintf("stale convert row: %s is now guarded for table %s, so its violation has gone; delete the row (%s)", r.key(), k.table, r.Ticket)})
			}
			continue
		}
		if r := convert[k]; r != nil {
			rep.PendingPairs++
			if !pendingSeen[r.key()] {
				pendingSeen[r.key()] = true
				rep.Pending = append(rep.Pending, fmt.Sprintf("%s %s [%s] (%s)", r.Package, r.Function, strings.Join(r.Tables, ", "), r.Ticket))
			}
			continue
		}
		out = append(out, Violation{Check: "O3", Pos: info.pos, Msg: fmt.Sprintf("%s writes configuration table %s with no guard: it must take a step.Step and write only in Step.Tx(), be an unexported helper called only from such functions, or be a system row of %s (ADR-0005 rule 10)", k.fn, k.table, O3WritersFile)})
	}
	// Rows against what was observed.
	for i := range rows {
		r := &rows[i]
		switch r.Disposition {
		case "convert":
			for _, t := range r.Tables {
				if _, ok := roots[rootKey{r.key(), t}]; !ok {
					out = append(out, Violation{Check: "O3", Pos: o3RowPos(root, r), Msg: fmt.Sprintf("stale convert row: %s no longer writes configuration table %s; delete the row (%s)", r.key(), t, r.Ticket)})
				}
			}
		case "system":
			rep.System++
			for _, t := range r.Tables {
				if !rowRoots[rootKey{r.key(), t}] {
					out = append(out, Violation{Check: "O3", Pos: o3RowPos(root, r), Msg: fmt.Sprintf("stale system row: %s is not the root of any write to configuration table %s", r.key(), t)})
				}
			}
			out = append(out, o3CheckCallers(root, r, refs[r.key()])...)
		}
	}
	sort.Strings(rep.Pending)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Pos < out[j].Pos })
	return out, rep, nil
}

// o3CheckCallers enforces a system row's callers: references only from listed callers and every
// listed caller a live reference. (An exported caller in the row's own package is a root of the write
// itself, see evalO3Target, so it needs its own guard or row.)
func o3CheckCallers(root string, r *o3Row, refs map[string]o3Ref) []Violation {
	var out []Violation
	callers := map[string]bool{}
	star := false
	if r.Callers != nil {
		for _, c := range *r.Callers {
			if c == "*" {
				star = true
			}
			callers[c] = true
		}
	}
	live := map[string]bool{}
	var rs []o3Ref
	for _, ref := range refs {
		rs = append(rs, ref)
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].pos < rs[j].pos })
	for _, ref := range rs {
		live[ref.from] = true
		if star || callers[ref.from] {
			continue
		}
		who := ref.from
		if who == "" {
			who = "a package-level initialiser in " + ref.pkg
		}
		out = append(out, Violation{Check: "O3", Pos: ref.pos, Msg: fmt.Sprintf("%s references system writer %s, which is not in its callers (%s); a new caller needs a reviewed row change", who, r.key(), o3CallerList(r))})
	}
	if !star {
		for _, c := range sortedKeys(callers) {
			if !live[c] {
				out = append(out, Violation{Check: "O3", Pos: o3RowPos(root, r), Msg: fmt.Sprintf("stale caller: %s no longer references %s; remove it from the row's callers", c, r.key())})
			}
		}
	}
	return out
}

func o3CallerList(r *o3Row) string {
	if r.Callers == nil || len(*r.Callers) == 0 {
		return "none"
	}
	return strings.Join(*r.Callers, ", ")
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func containsStr(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// splitFn splits "<package path>.<Func|Type.Method>" at the first dot after the last slash.
func splitFn(s string) (pkg, fn string) {
	i := strings.LastIndex(s, "/")
	j := strings.Index(s[i+1:], ".")
	if j < 0 {
		return s, ""
	}
	return s[:i+1+j], s[i+1+j+1:]
}

// --- the allow-list ----------------------------------------------------------------------------

func o3RowPos(root string, r *o3Row) string {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(O3WritersFile)))
	if err == nil {
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			if strings.Contains(l, `"package": "`+r.Package+`"`) && i+1 < len(lines) && strings.Contains(lines[i+1], `"function": "`+r.Function+`"`) {
				return fmt.Sprintf("%s:%d", O3WritersFile, i+1)
			}
		}
	}
	return O3WritersFile + ":1"
}

func loadO3Writers(root string, opt o3Opts) (*o3File, []o3Row, []Violation, error) {
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(O3WritersFile)))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("O3: %w (the allow-list of ADR-0005 rule 10)", err)
	}
	var f o3File
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, nil, nil, fmt.Errorf("O3: %s: %w", O3WritersFile, err)
	}
	var out []Violation
	bad := func(r *o3Row, format string, args ...any) {
		out = append(out, Violation{Check: "O3", Pos: o3RowPos(root, r), Msg: "malformed row " + r.key() + ": " + fmt.Sprintf(format, args...)})
	}
	for _, w := range f.Widening {
		if _, ok := f.Categories[w]; !ok {
			out = append(out, Violation{Check: "O3", Pos: O3WritersFile + ":1", Msg: "widening_categories names " + w + ", which is not in categories"})
		}
	}
	seen := map[string]bool{}
	for i := range f.Writers {
		r := &f.Writers[i]
		if r.Package == "" || !o3FuncRe.MatchString(r.Function) {
			bad(r, "package or function is missing or not <Func|Type.Method>")
		}
		if seen[r.key()] {
			bad(r, "duplicate row")
		}
		seen[r.key()] = true
		if len(r.Tables) == 0 {
			bad(r, "no tables")
		}
		tseen := map[string]bool{}
		for _, t := range r.Tables {
			if tseen[t] {
				bad(r, "table %s is listed twice", t)
			}
			tseen[t] = true
			if c, ok := opt.ClassOf(t); !ok || c != owners.Config {
				bad(r, "table %s is not a configuration (write-class config) table", t)
			}
		}
		if strings.TrimSpace(r.Reason) == "" {
			bad(r, "no reason")
		}
		if !o3TicketRe.MatchString(r.Ticket) {
			bad(r, "ticket %q is not T-<n>", r.Ticket)
		}
		switch r.Disposition {
		case "convert":
		case "system":
			if _, ok := f.Categories[r.Category]; !ok {
				bad(r, "unknown category %q", r.Category)
			}
			if r.Callers == nil {
				bad(r, "no callers (write [] for a writer reached only through an interface)")
				break
			}
			cseen := map[string]bool{}
			for _, c := range *r.Callers {
				p, fn := splitFn(c)
				if c != "*" && (p == "" || !o3FuncRe.MatchString(fn)) {
					bad(r, "caller %q is not <package>.<Func|Type.Method>", c)
				}
				if cseen[c] {
					bad(r, "caller %q is listed twice", c)
				}
				cseen[c] = true
				if c == "*" && (len(*r.Callers) != 1 || containsStr(f.Widening, r.Category)) {
					bad(r, `"*" must stand alone and is never allowed in a widening category`)
				}
			}
		default:
			bad(r, "disposition %q is neither system nor convert", r.Disposition)
		}
	}
	return &f, f.Writers, out, nil
}

// --- the o3-widening block ---------------------------------------------------------------------

type o3WideningEntry struct {
	cat     string
	callers []string
	line    int
}

func parseO3Widening(file string) (cats map[string]bool, entries map[string]o3WideningEntry, firstLine int, err error) {
	fh, err := os.Open(file)
	if err != nil {
		return nil, nil, 0, err
	}
	defer fh.Close()
	var (
		blocks [][]string
		starts []int
		cur    []string
		in     bool
		n      int
	)
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 1<<16), 1<<22)
	for sc.Scan() {
		n++
		line := strings.TrimRight(sc.Text(), " \t\r")
		switch {
		case !in && strings.TrimSpace(line) == o3Open:
			in, cur = true, nil
			starts = append(starts, n+1)
		case in && strings.TrimSpace(line) == o3Close:
			in = false
			blocks = append(blocks, cur)
		case in:
			cur = append(cur, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, nil, 0, err
	}
	if in {
		return nil, nil, 0, fmt.Errorf("%s: the %s block is never closed", file, o3Open)
	}
	if len(blocks) != 1 {
		return nil, nil, 0, fmt.Errorf("%s: %d %s blocks; ADR-0005 rule 10 holds exactly one", file, len(blocks), o3Open)
	}
	cats, entries = map[string]bool{}, map[string]o3WideningEntry{}
	for i, line := range blocks[0] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		at := starts[0] + i
		cat, rest, ok := strings.Cut(line, " ")
		rest = strings.TrimSpace(rest)
		if !ok || cat == "" {
			return nil, nil, 0, fmt.Errorf("%s:%d: o3-widening line %q is not `<category> <row> <- <callers>` or `<category> -`", file, at, line)
		}
		cats[cat] = true
		if rest == "-" {
			continue
		}
		name, calls, ok := strings.Cut(rest, "<-")
		name = strings.TrimSpace(name)
		if !ok || name == "" {
			return nil, nil, 0, fmt.Errorf("%s:%d: o3-widening line %q has no `<-` callers", file, at, line)
		}
		var callers []string
		for _, c := range strings.Split(calls, ",") {
			if c = strings.TrimSpace(c); c != "" {
				callers = append(callers, c)
			}
		}
		if len(callers) == 0 {
			return nil, nil, 0, fmt.Errorf("%s:%d: o3-widening line %q lists no callers", file, at, line)
		}
		if _, dup := entries[name]; dup {
			return nil, nil, 0, fmt.Errorf("%s:%d: o3-widening lists %s twice", file, at, name)
		}
		sort.Strings(callers)
		entries[name] = o3WideningEntry{cat: cat, callers: callers, line: at}
	}
	return cats, entries, starts[0], nil
}

func checkO3Widening(root, adr string, f *o3File, rows []o3Row) ([]Violation, error) {
	cats, entries, first, err := parseO3Widening(filepath.Join(root, filepath.FromSlash(adr)))
	if err != nil {
		return nil, fmt.Errorf("O3: %w", err)
	}
	pos := func(l int) string { return fmt.Sprintf("%s:%d", adr, l) }
	var out []Violation
	have := map[string]bool{}
	for _, c := range f.Widening {
		have[c] = true
	}
	for _, c := range sortedKeys(cats) {
		if !have[c] {
			out = append(out, Violation{Check: "O3", Pos: pos(first), Msg: fmt.Sprintf("the o3-widening block has category %s, which widening_categories of %s lacks", c, O3WritersFile)})
		}
	}
	for _, c := range sortedKeys(have) {
		if !cats[c] {
			out = append(out, Violation{Check: "O3", Pos: O3WritersFile + ":1", Msg: fmt.Sprintf("widening_categories has %s, which the ADR's o3-widening block lacks: moving a category into the widening set is an amendment reviewed by security-architect", c)})
		}
	}
	fileRows := map[string]*o3Row{}
	for i := range rows {
		r := &rows[i]
		if r.Disposition == "system" && cats[r.Category] {
			fileRows[r.key()] = r
		}
	}
	for _, name := range sortedStrKeys(entries) {
		e := entries[name]
		r := fileRows[name]
		if r == nil || r.Category != e.cat {
			out = append(out, Violation{Check: "O3", Pos: pos(e.line), Msg: fmt.Sprintf("the o3-widening block lists %s in category %s, but %s has no such system row", name, e.cat, O3WritersFile)})
			continue
		}
		var got []string
		if r.Callers != nil {
			got = append(got, *r.Callers...)
		}
		sort.Strings(got)
		if strings.Join(got, ",") != strings.Join(e.callers, ",") {
			out = append(out, Violation{Check: "O3", Pos: pos(e.line), Msg: fmt.Sprintf("widening row %s: callers in %s are [%s], the ADR block says [%s]; a new caller of a widening writer is an amendment to ADR-0005 reviewed by security-architect", name, O3WritersFile, strings.Join(got, ", "), strings.Join(e.callers, ", "))})
		}
	}
	for _, name := range sortedStrKeysRows(fileRows) {
		r := fileRows[name]
		if _, ok := entries[name]; !ok || entries[name].cat != r.Category {
			out = append(out, Violation{Check: "O3", Pos: o3RowPos(root, r), Msg: fmt.Sprintf("widening row %s (category %s) is not in the ADR's o3-widening block: adding a widening writer is an amendment to ADR-0005 reviewed by security-architect", name, r.Category)})
		}
	}
	return out, nil
}

func sortedStrKeys(m map[string]o3WideningEntry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedStrKeysRows(m map[string]*o3Row) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// --- migrations --------------------------------------------------------------------------------

var (
	o3CreateTable  = regexp.MustCompile(`(?i)\bcreate\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?"?([a-z_][a-z0-9_]*)"?`)
	o3QuotedBody   = regexp.MustCompile(`(?is)\b(?:function|procedure)\b[^;$]*?\bas\s*'|\bdo\s+(?:language\s+\w+\s+)?'`)
	o3DollarOpener = regexp.MustCompile(`\$[A-Za-z_]*\$`)
)

// dollarBodies returns the dollar-quoted bodies of a SQL text with the 1-based line each starts on,
// and the text with the bodies blanked.
func dollarBodies(sql string) (bodies []struct {
	text string
	line int
}, rest string) {
	var b strings.Builder
	i := 0
	for i < len(sql) {
		loc := o3DollarOpener.FindStringIndex(sql[i:])
		if loc == nil {
			b.WriteString(sql[i:])
			break
		}
		start := i + loc[0]
		tag := sql[start : i+loc[1]]
		end := strings.Index(sql[i+loc[1]:], tag)
		if end < 0 {
			b.WriteString(sql[i:])
			break
		}
		bodyStart := i + loc[1]
		bodyEnd := bodyStart + end
		b.WriteString(sql[i:start])
		b.WriteString(" BODY ")
		bodies = append(bodies, struct {
			text string
			line int
		}{sql[bodyStart:bodyEnd], 1 + strings.Count(sql[:bodyStart], "\n")})
		i = bodyEnd + len(tag)
	}
	return bodies, b.String()
}

// checkO3Migrations: a function, DO block or trigger body in a migration may not write a config
// table (top-level DML is allowed: it runs once as the migration role), and a quoted function body
// is refused because O3 cannot read it as dollar-quoted text.
func checkO3Migrations(root string, opt o3Opts) ([]Violation, error) {
	dir := filepath.Join(root, "migrations")
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Violation
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		rel := path.Join("migrations", e.Name())
		// The runner executes these lines, and everything below reads them as comments: only table
		// maintenance may stand there (migrations.After).
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "-- after: ") && !o3AfterLine.MatchString(line) {
				out = append(out, Violation{Check: "O3", Pos: fmt.Sprintf("%s:%d", rel, i+1), Msg: "an after statement may only be VACUUM or ANALYZE of one table: O3 cannot judge anything else there"})
			}
		}
		bodies, rest := dollarBodies(string(b))
		for _, bd := range bodies {
			for _, t := range opt.configTables(bd.text) {
				out = append(out, Violation{Check: "O3", Pos: fmt.Sprintf("%s:%d", rel, bd.line), Msg: fmt.Sprintf("a function, DO or trigger body writes configuration table %s: only top-level backfill DML may (ADR-0005 rule 10)", t)})
			}
		}
		stripped := o3BlockCmt.ReplaceAllString(rest, " ")
		stripped = o3LineCmt.ReplaceAllString(stripped, " ")
		if loc := o3QuotedBody.FindStringIndex(stripped); loc != nil {
			out = append(out, Violation{Check: "O3", Pos: fmt.Sprintf("%s:%d", rel, 1+strings.Count(stripped[:loc[0]], "\n")), Msg: "a function or DO body is single-quoted, so O3 cannot read it: write it dollar-quoted"})
		}
		for _, m := range o3CreateTable.FindAllStringSubmatch(stripped, -1) {
			if _, ok := opt.ClassOf(strings.ToLower(m[1])); !ok {
				out = append(out, Violation{Check: "O3", Pos: rel + ":1", Msg: fmt.Sprintf("table %s has no write class (add `-- write-class: %s config|system` and run make gen-modules)", m[1], m[1])})
			}
		}
	}
	return out, nil
}
