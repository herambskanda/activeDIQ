package inventory_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1176: a closure row stores one hop (parent_guid), not its whole via path, so a 127-deep chain over a big
// group costs about what a flat fan of the same number of rows costs. Stored with a full path the deep case was
// 5.3x the flat one (312 MB against 59 MB at 260k rows). Both cases are measured in the same table, in bytes
// (pg_column_size of the whole row), and both must hold the same number of rows.
func Test_group_closure_deep_chain_costs_what_a_flat_fan_costs(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		const members, depth = 400, 127
		e := setup(t, s)
		c := e.adA
		e.hStructure(t, c)
		var batch []inventory.Observation
		var guids []string
		for i := 0; i < members; i++ {
			g := hGUID(1, i+1)
			guids = append(guids, g)
			batch = append(batch, hUser{guid: g, sam: fmt.Sprintf("u%05d", i), rid: uint32(20000 + i), uac: i64(uacNormal), read: 15}.obs())
		}
		// Deep: chain i holds chain i-1, chain 0 holds the users. Flat: depth + 1 groups hold the users directly.
		batch = append(batch, hGroup(hGUID(2, 0), "Big", 3000, guids...))
		for i := 1; i <= depth; i++ {
			batch = append(batch, hGroup(hGUID(2, i), fmt.Sprintf("chain%03d", i), uint32(3000+i), hGUID(2, i-1)))
		}
		for i := 0; i <= depth; i++ {
			batch = append(batch, hGroup(hGUID(4, i), fmt.Sprintf("flat%03d", i), uint32(5000+i), guids...))
		}
		if _, err := e.populate(t, c, hBase.Add(time.Hour), batch...); err != nil {
			t.Fatalf("load: %v", err)
		}
		measure := func(prefix string) (rows, bytes int) {
			rows = e.count(t, `SELECT count(*) FROM public.inventory_group_members m WHERE connection_id = $1::uuid AND group_guid::text LIKE $2`, string(c), prefix+"%")
			bytes = e.count(t, `SELECT COALESCE(sum(pg_column_size(m.*)), 0)::bigint FROM public.inventory_group_members m WHERE connection_id = $1::uuid AND group_guid::text LIKE $2`, string(c), prefix+"%")
			return rows, bytes
		}
		deepRows, deepBytes := measure(hGUID(2, 0)[:8])
		flatRows, flatBytes := measure(hGUID(4, 0)[:8])
		t.Logf("deep chain: %d rows, %d bytes; flat fan: %d rows, %d bytes", deepRows, deepBytes, flatRows, flatBytes)
		if deepRows < flatRows || deepRows > flatRows+depth*(depth+1)/2 {
			t.Fatalf("deep %d rows against flat %d: the cases must hold the same number of rows (the deep case also lists the chain groups, plus the chain's own %d group rows)", deepRows, flatRows, depth*(depth+1)/2)
		}
		if deepBytes > 2*flatBytes {
			t.Errorf("deep chain stores %d bytes, flat fan %d: want within 2x (T-1176)", deepBytes, flatBytes)
		}
		// Not Unknown either: every deep group is expanded.
		if n := e.count(t, `SELECT count(*) FROM public.inventory_group_members WHERE connection_id = $1::uuid AND edge_kind = 'over_budget'`, string(c)); n != 0 {
			t.Errorf("%d groups over budget, want 0", n)
		}
	})
}
