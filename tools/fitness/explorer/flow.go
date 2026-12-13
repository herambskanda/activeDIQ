package main

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/packages"
)

// flows calls f for every place under n where a value of type src is put where a value of type dst is expected:
// arguments, conversions, assignments, declarations, returns, literals, sends, map keys and type arguments (dst
// is then any). sig is the signature of the function n is in, if it is inside one.
func flows(p *packages.Package, n ast.Node, sig *types.Signature, f func(dst, src types.Type, pos token.Pos)) {
	typeOf := p.TypesInfo.TypeOf
	// spread is the types of a value list, a single call that returns several unpacked.
	spread := func(es []ast.Expr) []types.Type {
		if len(es) == 1 {
			if t, ok := typeOf(es[0]).(*types.Tuple); ok {
				var out []types.Type
				for v := range t.Variables() {
					out = append(out, v.Type())
				}
				return out
			}
		}
		out := make([]types.Type, len(es))
		for i, e := range es {
			out[i] = typeOf(e)
		}
		return out
	}
	put := func(dst, src types.Type, pos token.Pos) {
		if dst != nil && src != nil {
			f(dst, src, pos)
		}
	}
	ast.Inspect(n, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncDecl:
			if o, ok := p.TypesInfo.Defs[x.Name].(*types.Func); ok && x.Body != nil {
				flows(p, x.Body, o.Signature(), f)
			}
			return false
		case *ast.FuncLit:
			s, _ := typeOf(x).(*types.Signature)
			flows(p, x.Body, s, f)
			return false
		case *ast.Ident:
			if in, ok := p.TypesInfo.Instances[x]; ok {
				for t := range in.TypeArgs.Types() {
					put(types.Universe.Lookup("any").Type(), t, x.Pos())
				}
			}
		case *ast.CallExpr:
			if tv := p.TypesInfo.Types[x.Fun]; tv.IsType() {
				if len(x.Args) == 1 {
					put(tv.Type, typeOf(x.Args[0]), x.Pos())
				}
				return true
			}
			t := typeOf(x.Fun)
			if t == nil {
				return true
			}
			s, ok := t.Underlying().(*types.Signature)
			if !ok {
				return true
			}
			ps := s.Params()
			for i, src := range spread(x.Args) {
				var dst types.Type
				switch {
				case s.Variadic() && i >= ps.Len()-1:
					dst = ps.At(ps.Len() - 1).Type()
					if sl, ok := dst.Underlying().(*types.Slice); ok && !x.Ellipsis.IsValid() {
						dst = sl.Elem()
					}
				case i < ps.Len():
					dst = ps.At(i).Type()
				}
				put(dst, src, x.Pos())
			}
		case *ast.AssignStmt:
			for i, src := range spread(x.Rhs) {
				if i < len(x.Lhs) {
					put(typeOf(x.Lhs[i]), src, x.Pos())
				}
			}
		case *ast.ValueSpec:
			if x.Type != nil {
				for _, src := range spread(x.Values) {
					put(typeOf(x.Type), src, x.Pos())
				}
			}
		case *ast.ReturnStmt:
			if sig != nil {
				for i, src := range spread(x.Results) {
					if i < sig.Results().Len() {
						put(sig.Results().At(i).Type(), src, x.Pos())
					}
				}
			}
		case *ast.SendStmt:
			if ch, ok := typeOf(x.Chan).Underlying().(*types.Chan); ok {
				put(ch.Elem(), typeOf(x.Value), x.Pos())
			}
		case *ast.IndexExpr:
			if t := typeOf(x.X); t != nil {
				if m, ok := t.Underlying().(*types.Map); ok {
					put(m.Key(), typeOf(x.Index), x.Pos())
				}
			}
		case *ast.CompositeLit:
			t := typeOf(x)
			if t == nil {
				return true
			}
			if ptr, ok := t.Underlying().(*types.Pointer); ok {
				t = ptr.Elem()
			}
			for i, e := range x.Elts {
				kv, keyed := e.(*ast.KeyValueExpr)
				if keyed {
					e = kv.Value
				}
				switch u := t.Underlying().(type) {
				case *types.Struct:
					if !keyed && i < u.NumFields() {
						put(u.Field(i).Type(), typeOf(e), e.Pos())
					} else if keyed {
						if id, ok := kv.Key.(*ast.Ident); ok {
							if v, ok := p.TypesInfo.Uses[id].(*types.Var); ok {
								put(v.Type(), typeOf(e), e.Pos())
							}
						}
					}
				case *types.Slice:
					put(u.Elem(), typeOf(e), e.Pos())
				case *types.Array:
					put(u.Elem(), typeOf(e), e.Pos())
				case *types.Map:
					if keyed {
						put(u.Key(), typeOf(kv.Key), kv.Key.Pos())
					}
					put(u.Elem(), typeOf(e), e.Pos())
				}
			}
		}
		return true
	})
}
