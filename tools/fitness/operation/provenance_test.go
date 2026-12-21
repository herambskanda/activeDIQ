package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckProvenance(t *testing.T) {
	write := func(root, name, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	write(root, provKindFiles[0], "const KeyObjectCreate = \"ad.object.create\"\n")
	write(root, provKindFiles[1], "const KeyUnlock = \"ad.user.unlock\"\n")
	write(root, "internal/compose/server/operation.go", "\tcfg.Provenance = newProvenance(db)\n")
	got, err := CheckProvenance(root)
	if err != nil || len(got) != 0 {
		t.Fatalf("clean tree: %v %v", got, err)
	}
	write(root, "internal/compose/server/operation.go", "\n")
	write(root, "internal/modules/x/x.go", "\ta, err := authn.CreateIn(ctx, tx, in)\n\ts.accounts.Bind(ctx, t, id)\n")
	write(root, provKindFiles[1], "const KeyNew = \"ad.user.setSecret\"\n")
	got, err = CheckProvenance(root)
	if err != nil || len(got) != 4 {
		t.Fatalf("broken tree: %v %v", got, err)
	}
	for _, v := range got {
		if !strings.Contains(v.String(), "PV [rule 8]") {
			t.Errorf("message: %s", v)
		}
	}
}

// A root with no composition root is a proof fixture for another check: PV has nothing to judge there.
func TestCheckProvenanceSkipsFixtureRoot(t *testing.T) {
	got, err := CheckProvenance(t.TempDir())
	if err != nil || len(got) != 0 {
		t.Fatalf("fixture root: %v %v", got, err)
	}
}
