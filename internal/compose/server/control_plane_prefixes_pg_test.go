package server

import (
	"context"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// control_plane_prefixes_db_parity: the list the database guard reads is the list authz.NeverCrosses
// reads, plus databaseOnly. The function is called as the runtime role, which is the role the guard
// trigger runs as.
func Test_control_plane_prefixes_db_parity(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db, err := store.Open(ctx, store.Config{DSN: s.NewMigratedDatabase(t).AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		var got []string
		if err := db.WithTenant(ctx, tenant.New(), func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT public.authz_control_plane_prefixes()`).Scan(&got)
		}); err != nil {
			t.Fatal(err)
		}
		want := authz.NeverCrossPrefixes()
		// Refused by the database but not yet by authz.NeverCrosses: the Go entry is another team's change
		// that has not landed. When it lands this fails; delete the entry here and in the rbac guard test.
		databaseOnly := []string{"compliance."}
		for _, p := range databaseOnly {
			if slices.Contains(want, p) {
				t.Errorf("%q is now in authz.NeverCrossPrefixes: remove it from databaseOnly", p)
			}
		}
		want = append(want, databaseOnly...)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("database prefixes %v, want authz.NeverCrossPrefixes plus %v: %v", got, databaseOnly, want)
		}
	})
}
