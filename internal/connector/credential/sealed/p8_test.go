package sealed_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// DM-11.I1 and ADR-0003 rule 6: only credential/sealed names the directory_credentials table, and only
// code under internal/connector/ or the composition root imports the package (which holds the one
// function that unseals an Entra key, behind Source).
func TestOnlySealedNamesTheTableAndOnlyTheConnectorImportsIt(t *testing.T) {
	if hits := scan(t, "../../../.."); len(hits) != 0 {
		t.Fatalf("DM-11 reached from outside credential/sealed:\n%s", strings.Join(hits, "\n"))
	}
}

func TestScanFlagsAnyGoFileOutsideTheAllowedPlaces(t *testing.T) {
	root := t.TempDir()
	put := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const named = "package x\n\nvar t = \"directory_" + "credentials\"\n"
	const imp = "package x\n\nimport _ \"github.com/skenzeriq/activediq/internal/connector/credential/" + "sealed\"\n"
	put("internal/connector/credential/sealed/ok.go", named)
	put("internal/connector/read/ok.go", imp)
	put("internal/compose/server/ok.go", imp)
	put("internal/modules/connections/bad.go", named)
	put("internal/modules/connections/bad2.go", imp)
	put("internal/platform/api/bad3.go", imp)
	hits := scan(t, root)
	if len(hits) != 3 {
		t.Fatalf("hits = %v; want the three files outside the allowed places", hits)
	}
}

func scan(t *testing.T, root string) []string {
	t.Helper()
	const (
		tableName  = "directory_" + "credentials"
		importPath = "internal/connector/credential/" + "sealed\""
	)
	own := "internal/connector/credential/sealed/"
	var hits []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "web", "garage", "knowledge", "migrations", "factory":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, own) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		s := string(b)
		if strings.Contains(s, tableName) && !strings.HasPrefix(rel, "internal/platform/store/owners/") {
			hits = append(hits, rel+": names the table")
		}
		if strings.Contains(s, importPath) &&
			!strings.HasPrefix(rel, "internal/connector/") && !strings.HasPrefix(rel, "internal/compose/server/") &&
			!strings.HasPrefix(rel, "tools/analyzers/policy/") { // the analyzer policy names the path as data; it imports nothing
			hits = append(hits, rel+": imports credential/sealed")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}
