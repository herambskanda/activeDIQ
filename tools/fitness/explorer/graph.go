package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
)

// The rules judge code wherever it sits: in a function, in the initialiser of a package variable, or in a value
// assigned to a package variable or a struct field. Each of those is a body of the object that holds it, so a
// reference to the object reaches the code.
type body struct {
	node ast.Node
	pkg  *packages.Package
	dir  string
}

// tracked says whether a variable holds code or data another function can reach: package level, or a field.
func tracked(v *types.Var) bool {
	return v.IsField() || v.Pkg() != nil && v.Parent() == v.Pkg().Scope()
}

func (c *checker) addBody(o types.Object, b body) {
	if b.node != nil {
		c.bodies[o] = append(c.bodies[o], b)
	}
}

// targets are the tracked variables an assignment to e changes: every variable and field on the way to it.
func targets(p *packages.Package, e ast.Expr) []*types.Var {
	var out []*types.Var
	for {
		var id *ast.Ident
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
			continue
		case *ast.StarExpr:
			e = x.X
			continue
		case *ast.IndexExpr:
			e = x.X
			continue
		case *ast.SelectorExpr:
			id, e = x.Sel, x.X
		case *ast.Ident:
			id, e = x, nil
		default:
			return out
		}
		if v, ok := p.TypesInfo.Uses[id].(*types.Var); ok && tracked(v) {
			out = append(out, v.Origin())
		}
		if e == nil {
			return out
		}
	}
}

// collect records every body of every object declared or assigned in p.
func (c *checker) collect(p *packages.Package, dir string) {
	at := func(n ast.Node) body { return body{n, p, dir} }
	// value i of an assignment of n names: one value each, or one call that gives them all.
	value := func(values []ast.Expr, i, n int) ast.Expr {
		switch {
		case len(values) == n:
			return values[i]
		case len(values) == 1:
			return values[0]
		}
		return nil
	}
	for _, f := range p.Syntax {
		for _, d := range f.Decls {
			switch x := d.(type) {
			case *ast.FuncDecl:
				if o, ok := p.TypesInfo.Defs[x.Name].(*types.Func); ok {
					c.funcs[o] = fn{x, p, dir}
					c.addBody(o, at(x))
				}
			case *ast.GenDecl:
				if x.Tok != token.VAR {
					continue
				}
				for _, s := range x.Specs {
					vs := s.(*ast.ValueSpec)
					for i, name := range vs.Names {
						o, ok := p.TypesInfo.Defs[name].(*types.Var)
						if !ok {
							// var _ = x has no object to reach, and no code can name it.
							continue
						}
						if v := value(vs.Values, i, len(vs.Names)); v != nil {
							c.addBody(o, at(v))
						}
					}
				}
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					if v := value(x.Rhs, i, len(x.Lhs)); v != nil {
						for _, o := range targets(p, l) {
							c.addBody(o, at(v))
						}
					}
				}
			case *ast.CompositeLit:
				t := p.TypesInfo.TypeOf(x)
				if t == nil {
					return true
				}
				if ptr, ok := t.Underlying().(*types.Pointer); ok {
					t = ptr.Elem()
				}
				s, ok := t.Underlying().(*types.Struct)
				if !ok {
					return true
				}
				for i, e := range x.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok {
							if v, ok := p.TypesInfo.Uses[id].(*types.Var); ok {
								c.addBody(v.Origin(), at(kv.Value))
							}
						}
					} else if i < s.NumFields() {
						c.addBody(s.Field(i).Origin(), at(e))
					}
				}
			}
			return true
		})
	}
}

// reach is every object reachable from the roots, the roots included, through the bodies follow admits. With
// methods set, naming a type of an admitted package, or a method of an interface, also reaches the methods that
// can answer, so code behind an interface is judged too.
func (c *checker) reach(roots []types.Object, follow func(dir string) bool, methods bool) map[types.Object]bool {
	out := map[types.Object]bool{}
	var visit func(o types.Object)
	visit = func(o types.Object) {
		if out[o] {
			return
		}
		out[o] = true
		for _, b := range c.bodies[o] {
			if !follow(b.dir) {
				continue
			}
			ast.Inspect(b.node, func(n ast.Node) bool {
				id, ok := n.(*ast.Ident)
				if !ok {
					return true
				}
				switch u := b.pkg.TypesInfo.Uses[id].(type) {
				case *types.Func:
					visit(u.Origin())
					if r := u.Signature().Recv(); methods && r != nil && types.IsInterface(r.Type()) && follow(c.dirOf(u.Pkg())) {
						for m := range c.funcs {
							if m.Name() == u.Name() && m.Signature().Recv() != nil && follow(c.funcs[m].dir) {
								visit(m)
							}
						}
					}
				case *types.Var:
					if tracked(u) {
						visit(u.Origin())
					}
				case *types.TypeName:
					if named, ok := types.Unalias(u.Type()).(*types.Named); methods && ok && follow(c.dirOf(u.Pkg())) {
						for m := range named.Methods() {
							visit(m)
						}
					}
				}
				return true
			})
		}
	}
	for _, o := range roots {
		visit(o)
	}
	return out
}
