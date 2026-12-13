package main

import (
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
)

const (
	reportsqlDir = "internal/platform/store/reportsql"
	inventoryDir = "internal/directory/inventory"
	moduleDir    = "internal/modules/explorer"
	handlerDir   = "internal/modules/directory"
	authzDir     = "internal/platform/authz"
)

// entries is the closed set of ADR-0011 E3: the exported reportsql functions that reach the scope renderer.
var entries = []string{"Compile", "CompileCount", "CompileSearch", "CompileTree", "CompileObjectHistory"}

// renderers are the functions that write scope SQL.
var renderers = []string{"planScope", "scopeSQL", "scopePredicate", "rowScopeSQL", "grantsSQL", "layerSQL", "termsSQL", "termSQL"}

var (
	// treeNames in a string that reads as SQL are the tree's own SQL, which lives in the CompileTree template.
	treeNames = regexp.MustCompile(`(?i)\b(ancestry|parent_guid|directory_objects)\b`)
	sqlish    = regexp.MustCompile(`(?i)\b(select|from|where|join|and|or|update|insert|delete|order by)\b|=|\$\d`)
	statement = regexp.MustCompile(`(?is)^\s*(select|with|insert|update|delete)\b.*\b(from|into|set|select)\b`)
	// scopeText is scope SQL written by hand: the array overlap or containment the term renderers use.
	scopeText = regexp.MustCompile(`&&|@>|<@`)
)

type fn struct {
	decl *ast.FuncDecl
	pkg  *packages.Package
	dir  string
}

type checker struct {
	res       *Result
	mod, root string
	pkgs      map[string]*packages.Package // by repository-relative directory
	funcs     map[*types.Func]fn
	bodies    map[types.Object][]body // functions, package variables and fields (graph.go)
}

func (c *checker) rel(p string) string {
	r, err := filepath.Rel(c.root, p)
	if err != nil {
		return p
	}
	return filepath.ToSlash(r)
}

func (c *checker) file(p *packages.Package, n ast.Node) string {
	return c.rel(p.Fset.Position(n.Pos()).Filename)
}

func (c *checker) add(check, rule string, p *packages.Package, pos token.Pos, msg string) {
	pp := p.Fset.Position(pos)
	v := Violation{check, rule, c.rel(pp.Filename) + ":" + strconv.Itoa(pp.Line), msg}
	if !slices.Contains(c.res.Violations, v) {
		c.res.Violations = append(c.res.Violations, v)
	}
}

func (c *checker) fail(rule, where, msg string) {
	c.res.Violations = append(c.res.Violations, Violation{"EX1", rule, where, msg})
}

func (c *checker) dirOf(p *types.Package) string {
	if p == nil {
		return ""
	}
	d, _ := strings.CutPrefix(p.Path(), c.mod+"/")
	return d
}

// explorerFile says whether a file is Explorer code by its place.
func explorerFile(file string) bool {
	d := path.Dir(file)
	return d == moduleDir || strings.HasPrefix(d, moduleDir+"/") ||
		(d == inventoryDir || d == handlerDir) && strings.HasPrefix(path.Base(file), "explorer")
}

func checkStatic(root string, res *Result) error {
	abs, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	pkgs, err := packages.Load(&packages.Config{Dir: abs, Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax |
		packages.NeedTypes | packages.NeedTypesInfo | packages.NeedImports | packages.NeedDeps | packages.NeedModule}, "./...")
	if err != nil {
		return err
	}
	c := &checker{res: res, root: abs, pkgs: map[string]*packages.Package{}, funcs: map[*types.Func]fn{}, bodies: map[types.Object][]body{}}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			return fmt.Errorf("%s does not type-check, so nothing is proven: %v", p.PkgPath, p.Errors[0])
		}
		if p.Module != nil {
			c.mod = p.Module.Path
		}
	}
	for _, p := range pkgs {
		dir := c.dirOf(p.Types)
		c.pkgs[dir] = p
		c.collect(p, dir)
	}
	for _, dir := range []string{reportsqlDir, inventoryDir} {
		if c.pkgs[dir] == nil {
			c.fail("subject-missing", dir, "the package the Explorer rules judge is missing")
			return nil
		}
	}
	c.callers()
	c.closedSet()
	c.definitions()
	c.inventorySQL()
	c.port()
	c.pathItem()
	return nil
}

// callers judges every file: who calls CompileTree, and what Explorer code outside inventory holds (EX1), and
// what any Explorer file imports (EX9).
func (c *checker) callers() {
	for dir, p := range c.pkgs {
		for _, f := range p.Syntax {
			file := c.file(p, f)
			ex := explorerFile(file)
			if ex {
				for _, im := range f.Imports {
					v, _ := strconv.Unquote(im.Path.Value)
					rel, _ := strings.CutPrefix(v, c.mod+"/")
					if rel == "internal/directory/client" || strings.HasPrefix(rel, "internal/directory/client/") ||
						strings.HasPrefix(rel+"/", "internal/connector/") || strings.Contains(strings.ToLower(v), "ldap") && rel != "internal/directory/ldapfilter" {
						c.add("EX9", "directory-import", p, im.Pos(), "an Explorer file imports "+v+": the Explorer reads the inventory only, never the live directory")
					}
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok {
					o, _ := p.TypesInfo.Uses[id].(*types.Func)
					if o == nil {
						return true
					}
					if o.Name() == "CompileTree" && c.dirOf(o.Pkg()) == reportsqlDir && dir != inventoryDir && dir != reportsqlDir {
						c.add("EX1", "compile-tree-caller", p, id.Pos(), "reportsql.CompileTree is used outside "+inventoryDir)
					}
					recv := o.Signature().Recv()
					if ex && dir != inventoryDir && recv != nil && c.dirOf(o.Pkg()) == authzDir && strings.HasSuffix(recv.Type().String(), ".ReadScope") &&
						(o.Name() == "Admits" || o.Name() == "Terms" || o.Name() == "Token") {
						c.add("EX1", "scope-method", p, id.Pos(), "Explorer code calls ReadScope."+o.Name()+": that is a second scope decision")
					}
				}
				if e, ok := n.(ast.Expr); ok && ex && dir != inventoryDir {
					if s, ok := constString(p, e); ok {
						if statement.MatchString(s) {
							c.add("EX1", "module-sql", p, e.Pos(), "the Explorer module holds SQL: the reads belong to the inventory port")
						}
						return false
					}
				}
				return true
			})
		}
	}
}

func constString(p *packages.Package, e ast.Expr) (string, bool) {
	tv, ok := p.TypesInfo.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

func inReportsql(dir string) bool { return dir == reportsqlDir }

// carriesCode says whether a value of t can run something: a variable of such a type that reaches the renderer
// is an entry like a function.
func carriesCode(t types.Type) bool {
	for range 8 {
		switch x := t.Underlying().(type) {
		case *types.Signature, *types.Interface:
			return true
		case *types.Pointer:
			t = x.Elem()
		case *types.Slice:
			t = x.Elem()
		case *types.Array:
			t = x.Elem()
		case *types.Map:
			t = x.Elem()
		case *types.Chan:
			t = x.Elem()
		default:
			return false
		}
	}
	return false
}

// closedSet asserts the exported entries to the renderer and that nothing else writes a scope (EX1).
func (c *checker) closedSet() {
	var got []string
	var roots []types.Object
	for o := range c.bodies {
		if c.dirOf(o.Pkg()) != reportsqlDir || !o.Exported() {
			continue
		}
		if v, ok := o.(*types.Var); ok && !carriesCode(v.Type()) {
			continue
		}
		for r := range c.reach([]types.Object{o}, inReportsql, false) {
			if r.Name() == "planScope" || r.Name() == "scopeSQL" {
				got = append(got, o.Name())
				roots = append(roots, o)
				break
			}
		}
	}
	for _, n := range entries {
		if !slices.Contains(got, n) {
			c.fail("closed-entry-set", reportsqlDir+" "+n, "the entry "+n+" does not reach planScope/scopeSQL: the set must be exactly "+strings.Join(entries, ", "))
		}
	}
	for _, n := range got {
		if !slices.Contains(entries, n) {
			c.fail("closed-entry-set", reportsqlDir+" "+n, "an exported function or variable outside the closed set reaches planScope/scopeSQL: a new statement needs an ADR-0011 amendment")
		}
	}
	c.entryValues()
	inside := c.reach(roots, inReportsql, false)
	emits := func(owner string, b body) {
		ast.Inspect(b.node, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				if u, ok := b.pkg.TypesInfo.Uses[id].(*types.Func); ok && c.dirOf(u.Pkg()) == reportsqlDir && slices.Contains(renderers, u.Name()) {
					c.add("EX1", "scope-emitter", b.pkg, id.Pos(), owner+" writes a scope fragment outside the call graph of the entries")
				}
			}
			if e, ok := n.(ast.Expr); ok {
				if s, ok := constString(b.pkg, e); ok {
					if scopeText.MatchString(s) {
						c.add("EX1", "scope-emitter", b.pkg, e.Pos(), owner+" writes scope SQL by hand outside the call graph of the entries")
					}
					return false
				}
			}
			return true
		})
	}
	for o, bs := range c.bodies {
		if inside[o] || slices.Contains(renderers, o.Name()) {
			continue
		}
		for _, b := range bs {
			if b.dir == reportsqlDir {
				emits(o.Name(), b)
			}
		}
	}
}

// entryValues: an entry or renderer is only ever called inside reportsql. Taken as a value (a variable, a
// field, an argument) it becomes a second way in that no call graph follows.
func (c *checker) entryValues() {
	p := c.pkgs[reportsqlDir]
	for _, f := range p.Syntax {
		called := map[*ast.Ident]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				switch fun := ast.Unparen(x.Fun).(type) {
				case *ast.Ident:
					called[fun] = true
				case *ast.SelectorExpr:
					called[fun.Sel] = true
				}
			case *ast.Ident:
				if u, ok := p.TypesInfo.Uses[x].(*types.Func); ok && !called[x] && c.dirOf(u.Pkg()) == reportsqlDir &&
					(slices.Contains(renderers, u.Name()) || slices.Contains(entries, u.Name()) && u.Signature().Recv() == nil) {
					c.add("EX1", "scope-entry-value", p, x.Pos(), u.Name()+" is taken as a value: an entry or renderer is only called, so the closed set stays closed")
				}
			}
			return true
		})
	}
}

// definitions: planScope, scopeSQL and each entry are declared exactly once, in reportsql (EX1).
func (c *checker) definitions() {
	for _, name := range append([]string{"planScope", "scopeSQL"}, entries...) {
		n := 0
		for o, d := range c.funcs {
			// Compile is an ordinary word: an entry is counted within reportsql only.
			if o.Name() != name || d.dir != reportsqlDir && slices.Contains(entries, name) {
				continue
			}
			if d.dir == reportsqlDir {
				n++
				continue
			}
			c.add("EX1", "second-definition", d.pkg, d.decl.Pos(), name+" is declared outside "+reportsqlDir)
		}
		if n != 1 {
			c.fail("definition-count", reportsqlDir+" "+name, fmt.Sprintf("%s is declared %d times, want once", name, n))
		}
	}
}

// inventorySQL: the Explorer's inventory code (its files, the methods of its Explorer types and every function
// of the package they reach) holds no SQL over the tree's table or columns (EX1).
func (c *checker) inventorySQL() {
	p := c.pkgs[inventoryDir]
	var roots []types.Object
	for o, d := range c.funcs {
		if d.dir != inventoryDir {
			continue
		}
		recv := ""
		if r := o.Signature().Recv(); r != nil {
			recv = strings.TrimPrefix(r.Type().String(), "*")
			recv = recv[strings.LastIndex(recv, ".")+1:]
		}
		if explorerFile(c.file(p, d.decl)) || strings.HasPrefix(recv, "Explorer") {
			roots = append(roots, o)
		}
	}
	check := func(n ast.Node) {
		ast.Inspect(n, func(m ast.Node) bool {
			if e, ok := m.(ast.Expr); ok {
				if s, ok := constString(p, e); ok {
					if treeNames.MatchString(s) && sqlish.MatchString(s) {
						c.add("EX1", "explorer-sql", p, e.Pos(), "Explorer code of "+inventoryDir+" holds SQL naming "+treeNames.FindString(s)+": that read belongs in the reportsql tree statements")
					}
					return false
				}
			}
			return true
		})
	}
	inInventory := func(dir string) bool { return dir == inventoryDir }
	for o := range c.reach(roots, inInventory, false) {
		for _, b := range c.bodies[o] {
			if b.dir == inventoryDir {
				check(b.node)
			}
		}
	}
	for _, f := range p.Syntax {
		if explorerFile(c.file(p, f)) {
			check(f)
		}
	}
}

var bannedNames = []string{"ancest", "parentguid", "parentid", "lineage", "trail", "pathguids"}

func isGUID(t types.Type) bool {
	n, ok := types.Unalias(t).(*types.Named)
	return ok && (strings.EqualFold(n.Obj().Name(), "uuid") || strings.EqualFold(n.Obj().Name(), "guid"))
}

func carriesGUID(t types.Type) bool {
	if isGUID(t) {
		return true
	}
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	s, ok := t.Underlying().(*types.Struct)
	if !ok {
		return false
	}
	for f := range s.Fields() {
		if isGUID(f.Type()) {
			return true
		}
	}
	return false
}

// port applies the ADR-0011 E3 deny-list to inventory.Explorer and the types of its signatures (EX1).
func (c *checker) port() {
	p := c.pkgs[inventoryDir]
	o := p.Types.Scope().Lookup("Explorer")
	var it *types.Interface
	if o != nil {
		it, _ = o.Type().Underlying().(*types.Interface)
	}
	if it == nil {
		c.fail("port-missing", inventoryDir, "the port interface inventory.Explorer is missing")
		return
	}
	seen := map[types.Type]bool{}
	name := func(n string, pos token.Pos) {
		f := strings.ToLower(strings.ReplaceAll(n, "_", ""))
		for _, b := range bannedNames {
			if strings.Contains(f, b) {
				c.add("EX1", "port-leak-name", p, pos, "the Explorer port carries the name "+n+" ("+b+")")
			}
		}
	}
	var visit func(t types.Type, pos token.Pos, path bool)
	visit = func(t types.Type, pos token.Pos, isPath bool) {
		t = types.Unalias(t)
		var elem types.Type
		switch x := t.(type) {
		case *types.Named:
			d := c.dirOf(x.Obj().Pkg())
			if seen[t] || d != inventoryDir && d != reportsqlDir {
				return
			}
			seen[t] = true
			name(x.Obj().Name(), x.Obj().Pos())
			for m := range x.Methods() {
				if m.Exported() {
					name(m.Name(), m.Pos())
					visit(m.Type(), m.Pos(), false)
				}
			}
			visit(x.Underlying(), x.Obj().Pos(), false)
		case *types.Pointer:
			visit(x.Elem(), pos, false)
		case *types.Signature:
			for _, tu := range []*types.Tuple{x.Params(), x.Results()} {
				for v := range tu.Variables() {
					visit(v.Type(), pos, false)
				}
			}
		case *types.Struct:
			for f := range x.Fields() {
				name(f.Name(), f.Pos())
				n, _ := f.Type().(*types.Slice)
				item := false
				if n != nil {
					e, _ := n.Elem().(*types.Named)
					item = f.Name() == "Path" && e != nil && e.Obj().Name() == "ExplorerPathItem"
				}
				visit(f.Type(), f.Pos(), item)
			}
		case *types.Interface:
			for m := range x.Methods() {
				name(m.Name(), m.Pos())
				visit(m.Type(), m.Pos(), false)
			}
		case *types.Slice:
			elem = x.Elem()
		case *types.Array:
			elem = x.Elem()
		case *types.Map:
			if isGUID(x.Key()) || isGUID(x.Elem()) {
				c.add("EX1", "port-leak-shape", p, pos, "the Explorer port carries a map of GUIDs")
			}
			visit(x.Key(), pos, false)
			visit(x.Elem(), pos, false)
		}
		if elem != nil {
			// A GUID type is itself an array of bytes: that is the identifier, not a list of them.
			if !isPath && carriesGUID(elem) {
				c.add("EX1", "port-leak-shape", p, pos, "the Explorer port carries a list of GUIDs or of structs holding one; only Path []ExplorerPathItem may")
			}
			visit(elem, pos, false)
		}
	}
	for m := range it.Methods() {
		name(m.Name(), m.Pos())
		visit(m.Type(), m.Pos(), false)
	}
}

// pathItem: ExplorerPathItem is built only in inventory's scanPathItem, from a row of the tree statement (EX1).
func (c *checker) pathItem() {
	inv := c.pkgs[inventoryDir]
	item := inv.Types.Scope().Lookup("ExplorerPathItem")
	if item == nil {
		c.fail("path-item", inventoryDir, "ExplorerPathItem is missing")
		return
	}
	is := func(p *packages.Package, e ast.Expr) bool {
		t := p.TypesInfo.TypeOf(e)
		n, ok := types.Unalias(t).(*types.Named)
		return ok && n.Obj().Name() == "ExplorerPathItem" && c.dirOf(n.Obj().Pkg()) == inventoryDir
	}
	builders := 0
	for dir, p := range c.pkgs {
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if ok && dir == inventoryDir && fd.Recv == nil && fd.Name.Name == "scanPathItem" {
					builders++
					for v := range p.TypesInfo.Defs[fd.Name].(*types.Func).Signature().Params().Variables() {
						if s := v.Type().String(); s != c.mod+"/"+reportsqlDir+".TreeNodeRow" && s != "github.com/jackc/pgx/v5.Rows" {
							c.add("EX1", "path-item-input", p, fd.Pos(), "scanPathItem takes "+s+": its only input is a row of the CompileTree statement")
						}
					}
					continue
				}
				ast.Inspect(d, func(n ast.Node) bool {
					built := false
					switch x := n.(type) {
					case *ast.CompositeLit:
						built = is(p, x)
					case *ast.CallExpr:
						if tv := p.TypesInfo.Types[x.Fun]; tv.IsType() {
							built = is(p, x)
						} else if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 {
							built = is(p, x.Args[0])
						}
					}
					if built {
						c.add("EX1", "path-item-built", p, n.Pos(), "ExplorerPathItem is built outside "+inventoryDir+".scanPathItem")
					}
					return true
				})
			}
		}
	}
	if builders != 1 {
		c.fail("path-item", inventoryDir, fmt.Sprintf("want exactly one scanPathItem, found %d", builders))
	}
}
