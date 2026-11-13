// Package attrtoken is TS2(e) of connector-contract §5.9.2: a directory attribute name that reaches a
// write is a write.AllowedAttr, minted only by write.CheckAttribute (the §8.10.4 deny-list), never a
// string. The pass reports, in non-test files:
//   - in internal/connector/write, a WriteOp body (a function stored in a WriteOp literal, or any
//     function taking an Authorised) with a string or []string parameter named for an attribute;
//   - in internal/connector/write, a struct field of string or []string type named for an attribute,
//     so a body cannot be handed one in a struct;
//   - in internal/connector/psx, an exported field of an exported struct, or a parameter of an exported
//     function, of string or []string type named for an attribute (a psx operation carries a name).
//
// "Named for an attribute" means the name contains "attr" (attr, attribute, attrName, attrs), case
// insensitively. Tests are not judged.
package attrtoken

import (
	"go/ast"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"

	"github.com/skenzeriq/activediq/tools/analyzers/util"
)

const Name = "attrtoken"

const (
	writeDir = "internal/connector/write"
	psxDir   = "internal/connector/psx"
)

var Analyzer = &analysis.Analyzer{
	Name: Name,
	Doc:  "TS2(e) (connector-contract §5.9.2): a WriteOp body or psx operation takes write.AllowedAttr, never a string, for an attribute name",
	Run:  run,
}

func run(pass *analysis.Pass) (any, error) {
	dir := util.PkgDir(pass)
	inWrite := dir == writeDir
	inPsx := dir == psxDir || strings.HasPrefix(dir, psxDir+"/")
	if !inWrite && !inPsx {
		return nil, nil
	}
	for _, f := range pass.Files {
		if util.SkipFile(pass, f) {
			continue
		}
		bodies := map[ast.Node]bool{}
		if inWrite {
			collectBodies(pass, f, bodies)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.StructType:
				checkFields(pass, x, inWrite, inPsx)
			case *ast.FuncDecl:
				if (inWrite && (bodies[x] || takesAuthorised(pass, x.Type))) || (inPsx && x.Name.IsExported()) {
					checkParams(pass, x.Type)
				}
			case *ast.FuncLit:
				if inWrite && (bodies[x] || takesAuthorised(pass, x.Type)) {
					checkParams(pass, x.Type)
				}
			}
			return true
		})
	}
	return nil, nil
}

// collectBodies marks every function stored in a field of a WriteOp composite literal.
func collectBodies(pass *analysis.Pass, f *ast.File, out map[ast.Node]bool) {
	decls := map[types.Object]*ast.FuncDecl{}
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok {
			decls[pass.TypesInfo.Defs[fd.Name]] = fd
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		cl, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if t, ok := types.Unalias(pass.TypesInfo.TypeOf(cl)).(*types.Named); !ok || t.Obj().Name() != "WriteOp" {
			return true
		}
		for _, el := range cl.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			switch v := kv.Value.(type) {
			case *ast.FuncLit:
				out[v] = true
			case *ast.Ident:
				if fd := decls[pass.TypesInfo.Uses[v]]; fd != nil {
					out[fd] = true
				}
			}
		}
		return true
	})
}

func takesAuthorised(pass *analysis.Pass, ft *ast.FuncType) bool {
	if ft.Params == nil {
		return false
	}
	for _, p := range ft.Params.List {
		if n, ok := types.Unalias(pass.TypesInfo.TypeOf(p.Type)).(*types.Named); ok && n.Obj().Name() == "Authorised" {
			return true
		}
	}
	return false
}

func attrNamed(name string) bool { return strings.Contains(strings.ToLower(name), "attr") }

func isStrings(pass *analysis.Pass, e ast.Expr) bool {
	t := pass.TypesInfo.TypeOf(e)
	if s, ok := t.(*types.Slice); ok {
		t = s.Elem()
	}
	b, ok := t.(*types.Basic)
	return ok && b.Kind() == types.String
}

func checkParams(pass *analysis.Pass, ft *ast.FuncType) {
	if ft.Params == nil {
		return
	}
	for _, p := range ft.Params.List {
		if !isStrings(pass, p.Type) {
			continue
		}
		for _, n := range p.Names {
			if attrNamed(n.Name) {
				report(pass, n, "parameter "+n.Name)
			}
		}
	}
}

func checkFields(pass *analysis.Pass, st *ast.StructType, inWrite, inPsx bool) {
	for _, fl := range st.Fields.List {
		if !isStrings(pass, fl.Type) {
			continue
		}
		for _, n := range fl.Names {
			if attrNamed(n.Name) && (inWrite || (inPsx && n.IsExported())) {
				report(pass, n, "field "+n.Name)
			}
		}
	}
}

func report(pass *analysis.Pass, n *ast.Ident, what string) {
	pass.Report(analysis.Diagnostic{Pos: n.Pos(), Category: Name,
		Message: "TS2(e) [attrtoken]: " + what + " carries an attribute name as string: take write.AllowedAttr, minted only by write.CheckAttribute (connector-contract §8.10.4)"})
}
