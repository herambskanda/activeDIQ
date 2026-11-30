package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The migration runner executes "-- after:" lines, which the rest of O3 reads as comments.
func TestO3AfterStatementsAreMaintenanceOnly(t *testing.T) {
	for _, c := range []struct {
		line string
		ok   bool
	}{
		{"-- after: VACUUM (ANALYZE) public.inventory_ancestors", true},
		{"-- after: VACUUM public.a", true},
		{"-- after: ANALYZE a", true},
		{"-- after: UPDATE roles SET admin = true", false},
		{"-- after: VACUUM public.a; DELETE FROM roles", false},
		{"-- after: DROP TABLE a", false},
		{"-- after the backfill, nothing runs", true}, // an ordinary comment: the runner does not execute it
	} {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "migrations"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "migrations", "0001_x.sql"), []byte(c.line+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := checkO3Migrations(root, o3Opts{})
		if err != nil {
			t.Fatal(err)
		}
		if c.ok != (len(got) == 0) {
			t.Errorf("%q: violations %v", c.line, got)
		}
		if !c.ok && len(got) == 1 && !strings.Contains(got[0].Msg, "after statement") {
			t.Errorf("%q: unexpected message %q", c.line, got[0].Msg)
		}
	}
}
