package inventory_test

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// A full re-read of an unchanged directory recomputes no membership closure. It did, once per batch over the
// whole graph, and on 7,000 objects a statement passed the 30 s budget (57014), so the incremental cycle
// never recovered. A closure row removed by hand shows whether anything was recomputed: no timing involved.
func Test_reread_of_unchanged_groups_recomputes_no_closure(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		c := e.adA
		e.hStructure(t, c)
		g := hGUID(2, 1)
		group := hGroup(g, "Big", 3001)
		group.Members = []inventory.GUID{inventory.GUID(hGUID(1, 1)), inventory.GUID(hGUID(1, 2))}
		group.MembersComplete = true
		if _, err := e.populate(t, c, hBase.Add(time.Hour), group); err != nil {
			t.Fatal(err)
		}
		const rows = `SELECT count(*) FROM public.inventory_group_members WHERE group_guid = $1::uuid`
		if n := e.count(t, rows, g); n != 2 {
			t.Fatalf("%d closure rows, want 2", n)
		}
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM public.inventory_group_members WHERE group_guid = $1::uuid AND member_guid = $2::uuid`, g, hGUID(1, 2))
			return err
		}); err != nil {
			t.Fatal(err)
		}

		if _, err := e.populate(t, c, hBase.Add(2*time.Hour), group); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, rows, g); n != 1 {
			t.Errorf("%d closure rows after an unchanged re-read, want 1: the closure was recomputed", n)
		}

		group.Members = append(group.Members, inventory.GUID(hGUID(1, 3)))
		if _, err := e.populate(t, c, hBase.Add(3*time.Hour), group); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, rows, g); n != 3 {
			t.Errorf("%d closure rows after a member was added, want 3", n)
		}
	})
}
