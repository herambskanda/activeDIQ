package inventory_test

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ParentOf feeds the Tier-0 statement of a move (T-2141): it must return the stored parent of a current row
// only, scoped to tenant and connection, and say "not found" for everything else so the caller fails closed.
func TestParentOfScopesAndFailsClosed(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		const (
			child   = "bbbbbbbb-0000-4000-8000-000000000001"
			parent  = "bbbbbbbb-0000-4000-8000-000000000002"
			head    = "bbbbbbbb-0000-4000-8000-000000000003"
			gone    = "bbbbbbbb-0000-4000-8000-000000000004"
			missing = "bbbbbbbb-0000-4000-8000-000000000005"
			other   = "bbbbbbbb-0000-4000-8000-000000000006"
		)
		e := setup(t, s)
		ins := func(tid tenant.ID, conn, guid, par, state string) {
			t.Helper()
			var pg any
			if par != "" {
				pg = par
			}
			if err := e.exec(tid, `INSERT INTO public.directory_objects (tenant_id, connection_id, object_guid, kind, object_class, parent_guid, observed_at, state)
				VALUES ($1::uuid, $2::uuid, $3::uuid, 'ou', 'organizationalUnit', $4::uuid, now(), $5)`, tid, conn, guid, pg, state); err != nil {
				t.Fatalf("seed: %v", err)
			}
		}
		ad := string(e.adA)
		ins(e.a, ad, child, parent, "live")
		ins(e.a, ad, head, "", "live")
		ins(e.a, ad, gone, parent, "deleted")
		// The same GUID in tenant B's connection names a different parent: it must never leak into A.
		ins(e.b, string(e.adB), child, other, "live")

		ctx := context.Background()
		ref := func(g string) inventory.Ref { return inventory.Ref{Connection: e.adA, Object: inventory.GUID(g)} }
		cases := []struct {
			name  string
			tid   func() (got inventory.GUID, found bool, err error)
			want  inventory.GUID
			found bool
		}{
			{"object with a parent", func() (inventory.GUID, bool, error) { return e.r.ParentOf(ctx, e.a, ref(child)) }, parent, true},
			{"head with NULL parent", func() (inventory.GUID, bool, error) { return e.r.ParentOf(ctx, e.a, ref(head)) }, "", false},
			{"missing row", func() (inventory.GUID, bool, error) { return e.r.ParentOf(ctx, e.a, ref(missing)) }, "", false},
			{"deleted row is not current", func() (inventory.GUID, bool, error) { return e.r.ParentOf(ctx, e.a, ref(gone)) }, "", false},
			{"other tenant sees its own parent", func() (inventory.GUID, bool, error) {
				return e.r.ParentOf(ctx, e.b, inventory.Ref{Connection: e.adB, Object: child})
			}, other, true},
			{"tenant B cannot read A's connection", func() (inventory.GUID, bool, error) { return e.r.ParentOf(ctx, e.b, ref(child)) }, "", false},
		}
		for _, c := range cases {
			got, found, err := c.tid()
			if err != nil || got != c.want || found != c.found {
				t.Errorf("%s: got (%q, %v, %v), want (%q, %v, nil)", c.name, got, found, err, c.want, c.found)
			}
		}
		if _, _, err := e.r.ParentOf(ctx, e.a, inventory.Ref{}); err == nil {
			t.Error("invalid ref accepted")
		}
	})
}
