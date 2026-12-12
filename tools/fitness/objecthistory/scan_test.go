// Package objecthistory holds the fitness rule of M2a-F4 decision 1: the object history statement is built in
// one place, reportsql.CompileObjectHistory, over the one scope renderer. The packages that read it for the
// object page hold no scope SQL of their own.
package objecthistory

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the working directory")
		}
		dir = parent
	}
}

// scopeTokens name the tables and columns a scope predicate is made of, and the array operator it uses. None may
// appear in a string literal of the history's consumers: they ask the compiler, they do not draw a scope.
var scopeTokens = []string{"directory_objects", "directory_object_changes", "directory_object_member_changes", "ancestry", "nc_guid", "parent_guid", "app.tenant_id", "@>"}

var sqlWord = regexp.MustCompile(`(?i)\b(select|insert into|update|delete from|where|from|join|with)\b.*\b(select|where|from|join|set|values)\b`)

// scanned are the files that read the history for the object page: the module package and the two files of
// inventory the history and the object read own.
func scanned(root string) []string {
	var files []string
	ms, _ := filepath.Glob(filepath.Join(root, "internal", "modules", "directory", "*.go"))
	files = append(files, ms...)
	for _, f := range []string{"object.go", "object_changes.go"} {
		files = append(files, filepath.Join(root, "internal", "directory", "inventory", f))
	}
	return files
}

// Problems are the violations found in the files of root, as "path: reason".
func problems(root string, files []string) []string {
	var out []string
	fset := token.NewFileSet()
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			out = append(out, f+": "+err.Error())
			continue
		}
		rel, _ := filepath.Rel(root, f)
		ast.Inspect(af, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			low := strings.ToLower(s)
			for _, tok := range scopeTokens {
				if strings.Contains(low, tok) {
					out = append(out, rel+":"+strconv.Itoa(fset.Position(lit.Pos()).Line)+": a string literal names "+strconv.Quote(tok)+": scope and history SQL is built only in reportsql.CompileObjectHistory")
				}
			}
			if sqlWord.MatchString(s) {
				out = append(out, rel+":"+strconv.Itoa(fset.Position(lit.Pos()).Line)+": a string literal holds SQL: the history is read only through reportsql")
			}
			return true
		})
	}
	return out
}

// callers reports every use of CompileObjectHistory outside reportsql itself and the inventory package.
func callers(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	fset := token.NewFileSet()
	for _, top := range []string{"internal", "cmd", "tools"} {
		_ = filepath.WalkDir(filepath.Join(root, top), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			if strings.HasPrefix(rel, "internal/platform/store/reportsql/") || strings.HasPrefix(rel, "internal/directory/inventory/") {
				return nil
			}
			af, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return nil
			}
			ast.Inspect(af, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "CompileObjectHistory" {
					out = append(out, rel+": calls CompileObjectHistory: only internal/directory/inventory compiles the history statement")
				}
				return true
			})
			return nil
		})
	}
	return out
}

func TestObjectHistory_NoHandWrittenScope(t *testing.T) {
	root := repoRoot(t)
	files := scanned(root)
	if len(files) < 3 {
		t.Fatalf("only %d files scanned: the scan is not looking at the module package", len(files))
	}
	for _, f := range files[len(files)-2:] {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("a scanned file is missing: %v", err)
		}
	}
	for _, p := range problems(root, files) {
		t.Error(p)
	}
	for _, p := range callers(t, root) {
		t.Error(p)
	}
}

// The scan itself must be able to fail: a file that draws a scope predicate or builds SQL is refused.
func TestObjectHistory_NoHandWrittenScope_ScannerFindsViolations(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.go")
	src := "package x\nconst a = `AND t.ancestry @> ARRAY[$1]`\nconst b = \"SELECT x FROM directory_object_changes WHERE y\"\nconst c = \"hello\"\n"
	if err := os.WriteFile(bad, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	got := problems(dir, []string{bad})
	if len(got) < 4 {
		t.Fatalf("found %d violations, want the ancestry, @>, table and SQL ones: %v", len(got), got)
	}
	for _, p := range got {
		if strings.Contains(p, `"hello"`) {
			t.Errorf("a clean literal was flagged: %s", p)
		}
	}
}
