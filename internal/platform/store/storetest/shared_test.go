package storetest

import (
	"context"
	"strings"
	"testing"
)

// T-1615 acceptance 2: two test packages that each need PostgreSQL, in one gate run, get one server and
// two databases, so neither waits on the other's data.
func TestSharedServerGivesEachPackageItsOwnDatabase(t *testing.T) {
	if why := dockerUnavailable(); why != "" {
		unavailable(t, why)
	}
	v := Versions()[0]
	ss, err := StartShared([]string{v})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ss.Stop)
	for _, e := range ss.Env() {
		k, val, _ := strings.Cut(e, "=")
		t.Setenv(k, val)
	}
	// Two "packages": each attaches by itself, as a separate test binary would.
	a, err := attachShared(v)
	if err != nil || a == nil {
		t.Fatalf("attach a: %v %v", a, err)
	}
	b, err := attachShared(v)
	if err != nil || b == nil {
		t.Fatalf("attach b: %v %v", b, err)
	}
	if !a.shared || !b.shared {
		t.Fatal("an attached server must be marked shared")
	}
	if a.addr != b.addr {
		t.Fatalf("one server expected, got %s and %s", a.addr, b.addr)
	}
	da, db := a.NewDatabase(t), b.NewDatabase(t)
	if da.Name == db.Name {
		t.Fatalf("both packages got database %s", da.Name)
	}
	ctx := context.Background()
	if err := da.ExecOwner(ctx, `CREATE TABLE only_in_a (id int)`); err != nil {
		t.Fatal(err)
	}
	got, err := db.OwnerStrings(ctx, `SELECT count(*)::text FROM pg_class WHERE relname = 'only_in_a'`)
	if err != nil || len(got) != 1 || got[0] != "0" {
		t.Fatalf("package b sees package a's table: %v %v", got, err)
	}
	// A package that changes cluster-wide state must not use the shared server.
	t.Setenv(sharedEnvPrefix+v, "bad")
	if _, err := attachShared(v); err == nil {
		t.Fatal("a malformed shared entry must fail loudly, not fall back silently")
	}
}
