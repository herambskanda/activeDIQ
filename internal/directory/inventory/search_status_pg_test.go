package inventory_test

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-2627 S2: SearchMetadata names the hit GUIDs as Subjects too, so the status read can use an index. The rows
// are the same as without it, and an object outside the caller's scope is in neither answer.
func Test_search_status_subjects_change_no_row(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		inside, other := sSrchUser(1, "praman", "Priya Raman"), sSrchUser(2, "bsmith", "Bea Smith")
		outside := hUser{guid: hGUID(1, 3), sam: "ohidden", rid: 2003, parent: hDom}.obs()
		if _, err := e.populate(t, e.adA, hBase, inside, other, outside); err != nil {
			t.Fatal(err)
		}
		// inside and outside are asked for; other is not; the OU is no user; the last GUID is no object.
		var conns, guids []authz.ObjectID
		for _, g := range []string{string(inside.Object), string(outside.Object), hOU, hGUID(1, 99)} {
			conns, guids = append(conns, rpID(string(e.adA))), append(guids, rpID(g))
		}
		sr := e.searcher(t)
		for _, c := range []struct {
			name  string
			scope authz.ReadScope
			want  int
		}{{"naming context", e.scopeNC(e.adA), 2}, {"OU subtree", e.scopeOU(e.adA), 1}} {
			restricted, open, max, err := sr.StatusQueries(c.scope, hBase, conns, guids)
			if err != nil {
				t.Fatal(err)
			}
			rows := func(q reportsql.Query) (out []string) {
				if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
					got, err := reportsql.ExecAll(ctx, tx, q, max)
					for _, r := range got {
						out = append(out, fmt.Sprintf("%v", r.Cells))
					}
					return err
				}); err != nil {
					t.Fatalf("%s: %v", c.name, err)
				}
				slices.Sort(out)
				return out
			}
			got, want := rows(restricted), rows(open)
			if len(want) != c.want {
				t.Fatalf("%s: rows without Subjects = %d, want %d (the comparison would prove nothing)", c.name, len(want), c.want)
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: Subjects changed the answer:\n%v\n%v", c.name, got, want)
			}
		}
	})
}
