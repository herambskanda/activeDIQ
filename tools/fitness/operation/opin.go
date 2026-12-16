package main

// The O-F4K rules of the M2b-F4K amendment that need types (ADR-0005, P10):
//
//   - create-verify: in an operation.Typed with Created set, Verify reads no object named by its Out
//     parameter, which carries the GUID Apply reported: it locates the object itself;
//   - verdict: a directory ref is written only under `case s.verified`, and recordSpec.object is set only
//     in the default branch of the verdict switch, so an object of a failed Verdict is never recorded.

import (
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

const (
	checkCreateVerify = "O-F4K.create-verify"
	checkVerdict      = "O-F4K.verdict"
	operationPkg      = "/internal/platform/operation"
)

// OpinReport counts what the two rules looked at, so a test of the repository can tell a pass from a
// rule that found nothing to check.
type OpinReport struct {
	Creates int // Typed values that set Created
	Refs    int // calls of recordRef
	Objects int // assignments of recordSpec.object
}

// CheckOpin returns the create-verify and verdict violations of the main module under root. A tree with
// no go.mod has nothing to check; one that does not type-check is an error, never a pass.
func CheckOpin(root string) ([]Violation, OpinReport, error) {
	var rep OpinReport
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return nil, rep, nil
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, rep, err
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	pkgs, err := packages.Load(&packages.Config{Dir: abs, Env: append(os.Environ(), "CGO_ENABLED=0"),
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedTypes | packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo}, "./...")
	if err != nil {
		return nil, rep, fmt.Errorf("O-F4K: loading packages: %w", err)
	}
	for _, p := range pkgs {
		if len(p.Errors) > 0 {
			return nil, rep, fmt.Errorf("O-F4K: package %s does not type-check (build first): %v", p.PkgPath, p.Errors[0])
		}
	}
	var out []Violation
	add := func(fset *token.FileSet, check string, pos token.Pos, msg string) {
		p := fset.Position(pos)
		file, err := filepath.Rel(abs, p.Filename)
		if err != nil {
			file = p.Filename
		}
		out = append(out, Violation{check, filepath.ToSlash(file) + ":" + strconv.Itoa(p.Line), msg})
	}

	prog, ssaPkgs := ssautil.Packages(pkgs, 0)
	prog.Build()
	for i, p := range pkgs {
		if ssaPkgs[i] == nil {
			continue
		}
		var fns []*ssa.Function
		if f := ssaPkgs[i].Func("init"); f != nil {
			fns = append(fns, f)
		}
		for _, file := range p.Syntax {
			for _, d := range file.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok {
					continue
				}
				if obj, ok := p.TypesInfo.Defs[fd.Name].(*types.Func); ok {
					if f := prog.FuncValue(obj); f != nil {
						fns = append(fns, f)
					}
				}
			}
		}
		for len(fns) > 0 {
			f := fns[0]
			fns = append(fns[1:], f.AnonFuncs...)
			createVerify(f, &rep, func(pos token.Pos, msg string) { add(p.Fset, checkCreateVerify, pos, msg) })
		}
		if strings.HasSuffix(p.PkgPath, operationPkg) {
			verdictRecords(p, &rep, func(pos token.Pos, msg string) { add(p.Fset, checkVerdict, pos, msg) })
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pos < out[j].Pos })
	return out, rep, nil
}

// typedField names the field fa addresses when it is a field of operation.Typed.
func typedField(fa *ssa.FieldAddr) string {
	ptr, ok := fa.X.Type().Underlying().(*types.Pointer)
	if !ok {
		return ""
	}
	n, ok := types.Unalias(ptr.Elem()).(*types.Named)
	if !ok || n.Obj().Name() != "Typed" || n.Obj().Pkg() == nil || !strings.HasSuffix(n.Obj().Pkg().Path(), operationPkg) {
		return ""
	}
	st, ok := n.Underlying().(*types.Struct)
	if !ok {
		return ""
	}
	return st.Field(fa.Field).Name()
}

// createVerify checks every operation.Typed for which f sets Created. It fails closed: a Verify it cannot
// find in f is a violation.
func createVerify(f *ssa.Function, rep *OpinReport, report func(token.Pos, string)) {
	created := map[ssa.Value]token.Pos{}
	verify := map[ssa.Value][]ssa.Value{}
	copied := map[ssa.Value][]ssa.Value{} // go/ssa builds `t := Typed{...}` in a temporary and copies it
	for _, b := range f.Blocks {
		for _, in := range b.Instrs {
			st, ok := in.(*ssa.Store)
			if !ok {
				continue
			}
			fa, ok := st.Addr.(*ssa.FieldAddr)
			if !ok {
				if load, ok := st.Val.(*ssa.UnOp); ok && load.Op == token.MUL {
					copied[st.Addr] = append(copied[st.Addr], load.X)
				}
				continue
			}
			if c, ok := st.Val.(*ssa.Const); ok && c.IsNil() {
				continue
			}
			switch typedField(fa) {
			case "Created":
				created[fa.X] = st.Pos()
			case "Verify":
				verify[fa.X] = append(verify[fa.X], st.Val)
			}
		}
	}
	for base, pos := range created {
		rep.Creates++
		values := verify[base]
		for _, src := range copied[base] {
			values = append(values, verify[src]...)
		}
		if len(values) == 0 {
			report(pos, "a create sets Created where its Verify is not set: the rule cannot read it")
		}
		for _, v := range values {
			if ct, ok := v.(*ssa.ChangeType); ok {
				v = ct.X
			}
			fn, _ := v.(*ssa.Function)
			if mc, ok := v.(*ssa.MakeClosure); ok {
				fn, _ = mc.Fn.(*ssa.Function)
			}
			if fn == nil || len(fn.Blocks) == 0 || len(fn.Params) == 0 {
				report(pos, "the Verify of a create is not a function literal: the rule cannot read it")
				continue
			}
			if at, bad := readsFrom(fn, []ssa.Value{fn.Params[len(fn.Params)-1]}); bad {
				if !at.IsValid() {
					at = pos
				}
				report(at, "the Verify of a create reads an object named by its Out parameter; locate it by parent and RDN")
			}
		}
	}
}

// readsFrom reports a call taking a context.Context (a read) with an argument derived from a seed. The
// taint follows values, stores into locals and closures; it is coarse (a tainted field taints its
// struct), so it errs towards reporting.
func readsFrom(fn *ssa.Function, seeds []ssa.Value) (token.Pos, bool) {
	tainted := map[ssa.Value]bool{}
	for _, s := range seeds {
		tainted[s] = true
	}
	changed := true
	mark := func(v ssa.Value) {
		for {
			if !tainted[v] {
				tainted[v], changed = true, true
			}
			switch a := v.(type) {
			case *ssa.FieldAddr:
				v = a.X
			case *ssa.IndexAddr:
				v = a.X
			default:
				return
			}
		}
	}
	for changed {
		changed = false
		for _, b := range fn.Blocks {
			for _, in := range b.Instrs {
				dirty := false
				for _, op := range in.Operands(nil) {
					dirty = dirty || *op != nil && tainted[*op]
				}
				if !dirty {
					continue
				}
				switch x := in.(type) {
				case *ssa.Store:
					if tainted[x.Val] {
						mark(x.Addr)
					}
					continue
				case *ssa.MapUpdate:
					mark(x.Map)
					continue
				case *ssa.MakeClosure:
					if inner, ok := x.Fn.(*ssa.Function); ok {
						var free []ssa.Value
						for i, bound := range x.Bindings {
							if tainted[bound] {
								free = append(free, inner.FreeVars[i])
							}
						}
						if at, bad := readsFrom(inner, free); bad {
							return at, true
						}
					}
				case ssa.CallInstruction:
					c := x.Common()
					ctx := false
					for _, a := range c.Args {
						ctx = ctx || types.TypeString(a.Type(), nil) == "context.Context"
					}
					if ctx {
						for _, a := range c.Args {
							if tainted[a] {
								return x.Pos(), true
							}
						}
						if c.IsInvoke() && tainted[c.Value] {
							return x.Pos(), true
						}
					}
					for _, a := range c.Args { // a helper may copy the value into what it is given
						if _, ptr := a.Type().Underlying().(*types.Pointer); ptr {
							mark(a)
						}
					}
				}
				if v, ok := in.(ssa.Value); ok && !tainted[v] {
					tainted[v], changed = true, true
				}
			}
		}
	}
	return token.NoPos, false
}

// verdictRecords checks the operation package's recording of a verified step.
func verdictRecords(p *packages.Package, rep *OpinReport, report func(token.Pos, string)) {
	isObject := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		return ok && sel.Sel.Name == "object" && namedName(p.TypesInfo.TypeOf(sel.X)) == "recordSpec"
	}
	for _, file := range p.Syntax {
		if strings.HasSuffix(p.Fset.Position(file.Pos()).Filename, "_test.go") {
			continue
		}
		var stack []ast.Node
		fn := ""
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return true
			}
			stack = append(stack, n)
			switch x := n.(type) {
			case *ast.FuncDecl:
				fn = x.Name.Name
			case *ast.CallExpr:
				if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "recordRef" {
					rep.Refs++
					if _, cc := caseOf(stack); cc == nil || len(cc.List) != 1 || !isVerified(p, cc.List[0]) {
						report(x.Pos(), "a directory ref is written outside `case s.verified`")
					}
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING && strings.Contains(x.Value, "INSERT INTO public.operation_directory_refs") && fn != "recordRef" {
					report(x.Pos(), "operation_directory_refs is written outside recordRef")
				}
			case *ast.CompositeLit:
				if namedName(p.TypesInfo.TypeOf(x)) != "recordSpec" {
					return true
				}
				for _, el := range x.Elts {
					kv, ok := el.(*ast.KeyValueExpr)
					if !ok {
						report(el.Pos(), "recordSpec is built without field names")
					} else if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "object" {
						report(el.Pos(), "recordSpec.object is set in a literal, outside the default branch of the verdict switch")
					}
				}
			case *ast.UnaryExpr:
				if x.Op == token.AND && isObject(x.X) {
					report(x.Pos(), "the address of recordSpec.object is taken")
				}
			case *ast.AssignStmt:
				for i, lhs := range x.Lhs {
					if !isObject(lhs) {
						continue
					}
					rep.Objects++
					sw, cc := caseOf(stack)
					var rhs ast.Expr
					if len(x.Lhs) == len(x.Rhs) {
						rhs = x.Rhs[i]
					}
					if cc == nil || cc.List != nil || !confirmedObject(p, sw, rhs) {
						report(x.Pos(), "recordSpec.object is set outside the default branch of the verdict switch (the one with `case !v.OK`)")
					}
				}
			}
			return true
		})
	}
}

// caseOf returns the innermost switch and case clause holding the last node of stack.
func caseOf(stack []ast.Node) (*ast.SwitchStmt, *ast.CaseClause) {
	for i := len(stack) - 1; i >= 2; i-- {
		if cc, ok := stack[i].(*ast.CaseClause); ok {
			sw, _ := stack[i-2].(*ast.SwitchStmt) // switch, its block, the clause
			return sw, cc
		}
	}
	return nil, nil
}

func isVerified(p *packages.Package, e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "verified" && namedName(p.TypesInfo.TypeOf(sel.X)) == "recordSpec"
}

// confirmedObject says rhs is v.Object of a Verdict v whose !v.OK is a case of the switch.
func confirmedObject(p *packages.Package, sw *ast.SwitchStmt, rhs ast.Expr) bool {
	sel, ok := rhs.(*ast.SelectorExpr)
	if !ok || sw == nil || sw.Tag != nil || sel.Sel.Name != "Object" || namedName(p.TypesInfo.TypeOf(sel.X)) != "Verdict" {
		return false
	}
	v := types.ExprString(sel.X)
	for _, s := range sw.Body.List {
		for _, e := range s.(*ast.CaseClause).List {
			if not, ok := e.(*ast.UnaryExpr); ok && not.Op == token.NOT && types.ExprString(not.X) == v+".OK" {
				return true
			}
		}
	}
	return false
}

func namedName(t types.Type) string {
	if t == nil {
		return ""
	}
	if ptr, ok := t.Underlying().(*types.Pointer); ok {
		t = ptr.Elem()
	}
	if n, ok := types.Unalias(t).(*types.Named); ok {
		return n.Obj().Name()
	}
	return ""
}
