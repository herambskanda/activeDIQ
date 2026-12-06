package rbac

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
)

func TestHoldsTenantRoot(t *testing.T) {
	cases := []struct {
		name  string
		roots []Root
		want  bool
	}{
		{"no roots", nil, false},
		{"directory root only", []Root{{Kind: OUSubtree, Connection: "c", GUID: "g"}}, false},
		{"tenant root", []Root{{Kind: TenantStore}}, true},
		{"tenant root excluded", []Root{{Kind: TenantStore}, {Kind: TenantStore, Exclude: true}}, false},
		{"exclude only", []Root{{Kind: TenantStore, Exclude: true}}, false},
	}
	for _, c := range cases {
		if got := holdsTenantRoot(Assignment{Roots: c.roots}); got != c.want {
			t.Errorf("%s: holdsTenantRoot = %v, want %v", c.name, got, c.want)
		}
	}
}

// A token layer drops tenant-wide authority whatever the assignment holds.
func TestGrantingTokenLayerDropsTenantWide(t *testing.T) {
	layer := authz.TokenLayer{}
	s := authz.NewReadScope(nil, &layer, nil, nil, "").Granting("reports.run", true)
	if s.TenantWide() {
		t.Fatal("a scope under a token layer must not be tenant-wide")
	}
}
