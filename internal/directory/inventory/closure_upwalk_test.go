package inventory_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1175: the affected-groups walk must not depend on planner statistics. A connection loaded without
// ANALYZE (a fresh sync) with a 127-deep chain of groups over a 2,000-member group must take a one-member
// change within the store's 30 s statement timeout. With the recursive SQL join this took 150 s.
func Test_group_closure_upward_walk_needs_no_statistics(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		const members, depth = 2000, 127
		defer inventory.SetClosureBudget(1_000_000, 2_000_000)()
		e := setup(t, s)
		c := e.adA
		e.hStructure(t, c)
		var users []inventory.Observation
		var guids []string
		for i := 0; i < members+1; i++ {
			g := hGUID(1, i+1)
			guids = append(guids, g)
			users = append(users, hUser{guid: g, sam: fmt.Sprintf("u%05d", i), rid: uint32(20000 + i), uac: i64(uacNormal), read: 15}.obs())
		}
		batch := append(users, hGroup(hGUID(2, 0), "Big", 3000, guids[:members]...))
		for i := 1; i <= depth; i++ {
			batch = append(batch, hGroup(hGUID(2, i), fmt.Sprintf("chain%03d", i), uint32(3000+i), hGUID(2, i-1)))
		}
		if _, err := e.populate(t, c, hBase.Add(time.Hour), batch...); err != nil {
			t.Fatalf("initial load: %v", err)
		}
		start := time.Now()
		if _, err := e.populate(t, c, hBase.Add(2*time.Hour), hGroup(hGUID(2, 0), "Big", 3000, guids...)); err != nil {
			t.Fatalf("a one-member change must not fail the batch: %v", err)
		}
		took := time.Since(start)
		t.Logf("one member added under a %d-deep chain: %v", depth, took)
		// The batch rewrites all 128 groups (about 254,000 rows, most of the time spent in the foreign-key
		// checks of the insert, not in the walk), so the bound here only guards:
		// no statement near the 30 s timeout and no failure.
		if took > 90*time.Second {
			t.Errorf("took %v, want under 90 s", took)
		}
		top := hGUID(2, depth)
		if n := e.count(t, `SELECT count(*) FROM public.inventory_group_members WHERE group_guid = $1::uuid AND member_guid = $2::uuid`, top, guids[members]); n != 1 {
			t.Errorf("the top of the chain lists the new member %d times, want 1", n)
		}
	})
}
