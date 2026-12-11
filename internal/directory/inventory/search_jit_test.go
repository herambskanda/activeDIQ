package inventory_test

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-2627 S2 (branch A): a universal search statement runs with JIT off for its transaction. At 50,000 objects
// the statement crosses jit_above_cost and JIT compilation was 53-67% of its execution time (S1 profile),
// paid on every query and never recovered. The setting is transaction-local, so it does not outlive the search.
func Test_search_runs_with_jit_off(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		for _, text := range []string{"seed person", "seed", "seeed prsn"} {
			p, err := searchkey.Classify(text)
			if err != nil {
				t.Fatal(err)
			}
			cq, err := reportsql.CompileSearch(e.seSource(t), reportsql.SearchQuery{Exact: p.Exact, Prefix: p.Prefix, Fuzzy: p.Fuzzy, GroupLimit: 5, Ceiling: 1000, Threshold: 0.5},
				reportsql.SearchScopes{"directory.read": e.scopeNC(e.adA)})
			if err != nil {
				t.Fatal(err)
			}
			var before, after string
			if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
				if err := tx.QueryRow(ctx, "SHOW jit").Scan(&before); err != nil {
					return err
				}
				if _, err := reportsql.ExecSearch(ctx, tx, cq); err != nil {
					return err
				}
				return tx.QueryRow(ctx, "SHOW jit").Scan(&after)
			}); err != nil {
				t.Fatalf("%q: %v", text, err)
			}
			if before != "on" {
				t.Fatalf("%q: jit before the search = %q, want the server default on (the test would prove nothing)", text, before)
			}
			if after != "off" {
				t.Errorf("%q: jit after the search = %q, want off", text, after)
			}
			// The next transaction starts from the server setting again.
			var next string
			if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error { return tx.QueryRow(ctx, "SHOW jit").Scan(&next) }); err != nil {
				t.Fatal(err)
			}
			if next != "on" {
				t.Errorf("%q: jit in the next transaction = %q, want on (transaction-local)", text, next)
			}
		}
	})
}
