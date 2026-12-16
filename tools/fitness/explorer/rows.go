package main

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
)

// The two row types whose values are proof that the tree statement trimmed them (ADR-0011 E3): a TreeNodeRow
// is what ExecTree scanned, and an ExplorerPathItem is what scanPathItem made of one. A value of either made or
// changed by hand is a row the scope never saw.
type guarded struct {
	rule       string // prefix of the rules: row or path-item
	dir, name  string
	underlying types.Type
}

// pathItem: nothing outside reportsql makes or changes a TreeNodeRow, and nothing outside scanPathItem makes
// or changes an ExplorerPathItem (EX1).
func (c *checker) pathItem() {
	inv := c.pkgs[inventoryDir]
	var gs []guarded
	fields := map[*types.Var]*guarded{}
	for _, g := range []guarded{{rule: "row", dir: reportsqlDir, name: "TreeNodeRow"}, {rule: "path-item", dir: inventoryDir, name: "ExplorerPathItem"}} {
		o := c.pkgs[g.dir].Types.Scope().Lookup(g.name)
		if o == nil {
			c.fail("path-item", g.dir, g.name+" is missing")
			return
		}
		g.underlying = o.Type().Underlying()
		gs = append(gs, g)
		if s, ok := g.underlying.(*types.Struct); ok {
			for f := range s.Fields() {
				fields[f] = &gs[len(gs)-1]
			}
		}
	}
	// named is the guarded type t is, through pointers.
	named := func(t types.Type) *guarded {
		if t == nil {
			return nil
		}
		if p, ok := t.Underlying().(*types.Pointer); ok {
			t = p.Elem()
		}
		n, ok := types.Unalias(t).(*types.Named)
		if !ok {
			return nil
		}
		for i := range gs {
			if n.Obj().Name() == gs[i].name && c.dirOf(n.Obj().Pkg()) == gs[i].dir {
				return &gs[i]
			}
		}
		return nil
	}
	// built is named, or an unnamed struct that is assignable to a guarded type.
	built := func(t types.Type) *guarded {
		if g := named(t); g != nil {
			return g
		}
		if t == nil {
			return nil
		}
		if s, ok := types.Unalias(t).(*types.Struct); ok {
			for i := range gs {
				if types.Identical(s, gs[i].underlying) {
					return &gs[i]
				}
			}
		}
		return nil
	}
	var holds func(t types.Type, depth int) *guarded
	holds = func(t types.Type, depth int) *guarded {
		if g := named(t); g != nil || depth > 6 {
			return g
		}
		switch x := t.Underlying().(type) {
		case *types.Pointer:
			return holds(x.Elem(), depth+1)
		case *types.Slice:
			return holds(x.Elem(), depth+1)
		case *types.Array:
			return holds(x.Elem(), depth+1)
		case *types.Map:
			return holds(x.Elem(), depth+1)
		case *types.Struct:
			for f := range x.Fields() {
				if g := holds(f.Type(), depth+1); g != nil {
					return g
				}
			}
		}
		return nil
	}

	builders := 0
	for dir, p := range c.pkgs {
		for _, f := range p.Syntax {
			for _, d := range f.Decls {
				scan := false
				if fd, ok := d.(*ast.FuncDecl); ok && dir == inventoryDir && fd.Recv == nil && fd.Name.Name == "scanPathItem" {
					builders, scan = builders+1, true
					c.scanInput(p, fd)
				}
				c.handMade(p, dir, d, scan, fields, built, holds)
			}
		}
	}
	if inv.Types.Scope().Lookup("scanPathItem") == nil || builders != 1 {
		c.fail("path-item", inventoryDir, fmt.Sprintf("want exactly one scanPathItem, found %d", builders))
	}
}

func (c *checker) scanInput(p *packages.Package, fd *ast.FuncDecl) {
	params := p.TypesInfo.Defs[fd.Name].(*types.Func).Signature().Params()
	want := c.mod + "/" + reportsqlDir + ".TreeNodeRow"
	if params.Len() != 1 || params.At(0).Type().String() != want {
		c.add("EX1", "path-item-input", p, fd.Pos(), "scanPathItem takes "+params.String()+": its only input is one "+want+" of the CompileTree statement")
	}
}

// handMade reports every place under d that makes or changes a guarded value. scan marks scanPathItem, the
// one place that makes a path item.
func (c *checker) handMade(p *packages.Package, dir string, d ast.Decl, scan bool, fields map[*types.Var]*guarded,
	built func(types.Type) *guarded, holds func(types.Type, int) *guarded) {
	allowed := func(g *guarded) bool {
		return g.rule == "row" && dir == reportsqlDir || g.rule == "path-item" && scan
	}
	report := func(g *guarded, what string, pos token.Pos, msg string) {
		if !allowed(g) {
			c.add("EX1", g.rule+"-"+what, p, pos, g.name+" "+msg+": only the tree statement's scan and scanPathItem make these values")
		}
	}
	// written is an lvalue, or an operand of &: a guarded field on the way to it, or a whole guarded value.
	written := func(e ast.Expr, whole bool) {
		if whole {
			if g := built(p.TypesInfo.TypeOf(e)); g != nil {
				report(g, "written", e.Pos(), "is handed out by address")
			}
		}
		for {
			switch x := e.(type) {
			case *ast.ParenExpr:
				e = x.X
			case *ast.StarExpr:
				e = x.X
			case *ast.IndexExpr:
				e = x.X
			case *ast.SelectorExpr:
				if v, ok := p.TypesInfo.Uses[x.Sel].(*types.Var); ok {
					if g := fields[v.Origin()]; g != nil {
						report(g, "written", x.Pos(), "field "+v.Name()+" is written")
					}
				}
				e = x.X
			default:
				return
			}
		}
	}
	ast.Inspect(d, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			if g := built(p.TypesInfo.TypeOf(x)); g != nil {
				report(g, "built", x.Pos(), "is built by a literal")
			}
		case *ast.CallExpr:
			var t types.Type
			if tv := p.TypesInfo.Types[x.Fun]; tv.IsType() {
				t = tv.Type
			} else if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "new" && len(x.Args) == 1 {
				t = p.TypesInfo.TypeOf(x.Args[0])
			}
			if g := built(t); g != nil {
				report(g, "built", x.Pos(), "is built by a conversion or new")
			}
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				written(l, false)
			}
		case *ast.IncDecStmt:
			written(x.X, false)
		case *ast.RangeStmt:
			if x.Tok == token.ASSIGN {
				written(x.Key, false)
				written(x.Value, false)
			}
		case *ast.UnaryExpr:
			if _, lit := x.X.(*ast.CompositeLit); x.Op == token.AND && !lit {
				written(x.X, true)
			}
		}
		return true
	})
	flows(p, d, nil, func(dst, src types.Type, pos token.Pos) {
		if _, ptr := src.Underlying().(*types.Pointer); ptr && types.IsInterface(dst) {
			if g := holds(src, 0); g != nil {
				report(g, "decoded", pos, "can be filled through a pointer put behind an interface")
			}
		}
	})
}
