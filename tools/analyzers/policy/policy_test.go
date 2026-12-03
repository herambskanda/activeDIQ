package policy

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	cases := []struct {
		rel, pat string
		want     bool
	}{
		{"internal/platform/proc", "internal/platform/proc", true},
		{"internal/platform/proc/inner", "internal/platform/proc", true},
		{"internal/platform/procfoo", "internal/platform/proc", false},
		{"internal/platform/export/csv", "**/export/csv", true},
		{"internal/reports/export/csv/x", "**/export/csv", true},
		{"export/csv", "**/export/csv", true},
		{"internal/export/csvx", "**/export/csv", false},
		{"internal/platform/tlsconfig", "**/tlsconfig", true},
	}
	for _, c := range cases {
		if got := Match(c.rel, c.pat); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.rel, c.pat, got, c.want)
		}
	}
}

func TestToolTier(t *testing.T) {
	for rel, want := range map[string]bool{"tools/fitness/x": true, "lab/seed": true, "internal/tools": false, "toolsx": false} {
		if IsToolTier(rel) != want {
			t.Errorf("IsToolTier(%q) != %v", rel, want)
		}
	}
}

func TestTestSupport(t *testing.T) {
	for rel, want := range map[string]bool{
		"internal/platform/store/storetest":            true,
		"internal/platform/jobs/jobstest":              true,
		"internal/platform/operation/operationtest":    true,
		"internal/platform/tenant/tenanttest":          true,
		"internal/connector/graph/graphtest":           true,
		"internal/connector/credential/credentialtest": true,
		"internal/connector/credential":                false,
		"internal/connector/graph":                     false,
		"internal/platform/tenant":                     false,
		"internal/platform/operation":                  false,
		"internal/platform/jobs":                       false,
		"internal/platform/store":                      false,
		"internal/platform/store/footest":              false,
		"internal/modules/storetest":                   false,
	} {
		if IsTestSupport(rel) != want {
			t.Errorf("IsTestSupport(%q) != %v", rel, want)
		}
	}
}

func TestIsSQLForwarder(t *testing.T) {
	for _, c := range []struct {
		rel, recv string
		want      bool
	}{
		{"internal/platform/store", "tx", true},
		{"internal/platform/store", "other", false},
		{"internal/platform/store/storetest", "tx", false},
		{"internal/modules/m", "tx", false},
	} {
		if got := IsSQLForwarder(c.rel, c.recv); got != c.want {
			t.Errorf("IsSQLForwarder(%q, %q) = %v, want %v", c.rel, c.recv, got, c.want)
		}
	}
}

func TestIsMigrationApplier(t *testing.T) {
	for _, c := range []struct {
		rel, fn string
		want    bool
	}{
		{"internal/platform/store/migrate", "apply", true},
		{"internal/platform/store/migrate", "runAfter", true},
		{"internal/platform/store/migrate", "load", false},
		{"internal/platform/store", "apply", false},
		{"internal/modules/m", "apply", false},
	} {
		if got := IsMigrationApplier(c.rel, c.fn); got != c.want {
			t.Errorf("IsMigrationApplier(%q, %q) = %v, want %v", c.rel, c.fn, got, c.want)
		}
	}
}

// unlistedKits returns the directories under root/internal that hold a non-_test Go file, are named
// …test or …fake, and are not in TestSupport.
func unlistedKits(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(filepath.Join(root, "internal"), func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		base := d.Name()
		if !strings.HasSuffix(base, "test") && !strings.HasSuffix(base, "fake") {
			return nil
		}
		ents, err := os.ReadDir(p)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") && !IsTest(e.Name()) {
				rel, _ := filepath.Rel(root, p)
				if rel = filepath.ToSlash(rel); !IsTestSupport(rel) {
					out = append(out, rel)
				}
				break
			}
		}
		return nil
	})
	return out, err
}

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
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

// TestTestSupportComplete: a non-_test package under internal/ named …test or …fake must be listed
// in TestSupport, so the next test kit cannot be missed (T-1493, T-1676, T-1679).
func TestTestSupportComplete(t *testing.T) {
	got, err := unlistedKits(repoRoot(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range got {
		t.Errorf("%s looks like a test kit (name ends in test/fake) but is not in policy.TestSupport", d)
	}
}

// TestUnlistedKitDetected proves the guard fails on a violation.
func TestUnlistedKitDetected(t *testing.T) {
	root := t.TempDir()
	for f, body := range map[string]string{
		"internal/x/xtest/k.go":                  "package xtest\n",
		"internal/platform/store/storetest/k.go": "package storetest\n",
		"internal/y/onlytests_test/k_test.go":    "package y\n",
	} {
		full := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got, err := unlistedKits(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "internal/x/xtest" {
		t.Fatalf("unlistedKits = %v, want [internal/x/xtest]", got)
	}
}
