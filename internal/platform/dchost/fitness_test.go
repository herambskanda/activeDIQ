package dchost

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestServerMainChecksDCFirst is the fitness check for TM-TB16-T1: in cmd/server, main calls
// dchost.Enforce as the second statement (after prochardening.Apply) and before any other call that
// could read configuration, open a listener or dispatch a subcommand.
func TestServerMainChecksDCFirst(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "../../../cmd/server/main.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fd, ok := d.(*ast.FuncDecl)
		if !ok || fd.Name.Name != "main" {
			continue
		}
		if len(fd.Body.List) < 3 {
			t.Fatal("main too short")
		}
		is, ok := fd.Body.List[1].(*ast.IfStmt)
		if !ok {
			t.Fatal("second statement of main must be `if code := dchost.Enforce(os.Stderr); code != 0 { os.Exit(code) }` (TM-TB16-T1)")
		}
		as, ok := is.Init.(*ast.AssignStmt)
		if !ok || len(as.Rhs) != 1 {
			t.Fatal("dchost.Enforce initialiser missing")
		}
		call, ok := as.Rhs[0].(*ast.CallExpr)
		if !ok {
			t.Fatal("dchost.Enforce call missing")
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if id, isID := sel.X.(*ast.Ident); !ok || !isID || id.Name != "dchost" || sel.Sel.Name != "Enforce" {
			t.Fatal("second statement of main must call dchost.Enforce (TM-TB16-T1)")
		}
		return
	}
	t.Fatal("func main not found")
}
