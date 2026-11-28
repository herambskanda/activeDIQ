package replstatus

// T-1903 AC3 (authz review §3, E5): the only non-test caller of ReadReplicationStatus (and of the
// session-level ad.Session.ReadReplication) is the reports run path. A static scan of every
// non-test Go file in the module; a new caller must be added to allowedCallers in review.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// allowedCallers are repo-relative directories (slash form) whose non-test files may call the RPC.
// The reports run path adds its package here when it is built (T-1512).
var allowedCallers = []string{
	"internal/connector/replstatus", // the handler and its gRPC transport
	"internal/proto",                // generated stubs
}

func TestOnlyReportsRunPathCallsReadReplicationStatus(t *testing.T) {
	root := "../../.."
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root: %v", err)
	}
	fset := token.NewFileSet()
	seen := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || n == "vendor" || n == ".activeDIQ-worktrees" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		for _, a := range allowedCallers {
			if strings.HasPrefix(rel, a+"/") {
				return nil
			}
		}
		f, err := parser.ParseFile(fset, p, nil, 0)
		if err != nil {
			return nil // not this test's concern
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && (sel.Sel.Name == "ReadReplicationStatus" || sel.Sel.Name == "ReadReplication") {
				t.Errorf("%s: %s referenced outside the reports run path", fset.Position(sel.Pos()), sel.Sel.Name)
			}
			return true
		})
		seen++
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if seen < 50 {
		t.Fatalf("scanned only %d files; the walk is broken", seen)
	}
}
