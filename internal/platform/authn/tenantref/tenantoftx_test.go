package tenantref_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// rbac.TenantOfTx turns a store.Tx into a tenant.ID. store.Tx is an open interface, so a fake Tx could
// return request text: its callers outside rbac are pinned per file, as tenantref's importers are.
var tenantOfTxPermitted = []string{"internal/platform/securityalerts/action.go"}

// tenantOfTxUsers returns the root-relative non-test files outside rbac that reference rbac.TenantOfTx
// (or dot-import rbac, which would hide such a reference).
func tenantOfTxUsers(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	for _, top := range scanRoots {
		dir := filepath.Join(root, top)
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			continue
		}
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, p)
			rel = filepath.ToSlash(rel)
			if filepath.ToSlash(filepath.Dir(rel)) == "internal/platform/rbac" {
				return nil
			}
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				return err
			}
			names, found := map[string]bool{}, false
			for _, im := range f.Imports {
				path, _ := strconv.Unquote(im.Path.Value)
				if !strings.HasSuffix(path, "/internal/platform/rbac") {
					continue
				}
				switch {
				case im.Name == nil:
					names["rbac"] = true
				case im.Name.Name == ".":
					found = true
				default:
					names[im.Name.Name] = true
				}
			}
			ast.Inspect(f, func(n ast.Node) bool {
				if s, ok := n.(*ast.SelectorExpr); ok && s.Sel.Name == "TenantOfTx" {
					if x, ok := s.X.(*ast.Ident); ok && names[x.Name] {
						found = true
					}
				}
				return true
			})
			if found {
				out = append(out, rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	slices.Sort(out)
	return out
}

func TestOnlyPermittedFilesUseTenantOfTx(t *testing.T) {
	root, err := filepath.Abs("../../../..")
	if err != nil {
		t.Fatal(err)
	}
	if got := tenantOfTxUsers(t, root); !slices.Equal(got, tenantOfTxPermitted) {
		t.Fatalf("rbac.TenantOfTx is referenced by %v, want %v (a new file is a security review item)", got, tenantOfTxPermitted)
	}
}

func TestTenantOfTxScanCatchesBypasses(t *testing.T) {
	root := t.TempDir()
	imp := `"example.com/m/internal/platform/rbac"`
	for rel, src := range map[string]string{
		"internal/a/call.go":  "package a\nimport " + imp + "\nvar _ = rbac.TenantOfTx\n",
		"internal/a/alias.go": "package a\nimport r " + imp + "\nvar _ = r.TenantOfTx\n",
		"cmd/b/dot.go":        "package main\nimport . " + imp + "\n",
		"internal/a/other.go": "package a\nimport " + imp + "\nvar _ = rbac.Other\n",
	} {
		p := filepath.Join(root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"cmd/b/dot.go", "internal/a/alias.go", "internal/a/call.go"}
	if got := tenantOfTxUsers(t, root); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}
