package inventory_test

import (
	"context"
	"reflect"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1931 AC1 and AC2 (ADR-0011 rule 9, SE3): the BitLocker key ID is found only by a caller holding the
// key-read permission; a directory.read-only caller sees exactly what they see in a world with no key-ID keys;
// and no recovery password reaches the object row or the keys.
func Test_search_bitlocker_key_id_is_gated(t *testing.T) {
	storetest.EachVersion(t, gatedKeyIDWorld)
}

// gatedKeyIDWorld is the SE3 world for the gated key kind (also run by Test_search_scope_matches_read_oracle).
func gatedKeyIDWorld(t *testing.T, s *storetest.Server) {
	{
		e := setup(t, s)
		e.hStructure(t, e.adA)
		sr := e.searcher(t)
		c := sSrchUser(2, "web02$", "WEB02")
		c.Kind = inventory.KindComputer
		c.Class = "computer"
		c.Attributes = map[string]any{
			inventory.BagBitLockerKeyIDs: []any{"A1B2C3D4", "not-a-key", seededRecoveryPassword, "a1b2c3d4e5"},
		}
		if _, err := e.populate(t, e.adA, hBase, c); err != nil {
			t.Fatal(err)
		}
		// the keys: the one whole key ID, lower case, and nothing else of the bag
		kid := e.strings(t, `SELECT key FROM public.inventory_search_keys WHERE key_kind = 16`)
		if !reflect.DeepEqual(kid, []string{"a1b2c3d4"}) {
			t.Fatalf("key-ID keys = %v", kid)
		}
		if n := e.strings(t, `SELECT count(*)::text FROM public.inventory_search_keys WHERE key LIKE '%123456%'`); n[0] != "0" {
			t.Errorf("a recovery password reached the keys: %v", n)
		}

		both := reportsql.SearchScopes{"directory.read": e.scopeNC(e.adA), searchkey.BitLockerKeyRead: e.scopeNC(e.adA)}
		readOnly := reportsql.SearchScopes{"directory.read": e.scopeNC(e.adA)}
		run := func(sc reportsql.SearchScopes, text string) inventory.SearchResult {
			var res inventory.SearchResult
			if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) (err error) {
				res, err = sr.Search(ctx, tx, e.a, sc, inventory.SearchRequest{Text: text})
				return
			}); err != nil {
				t.Fatal(err)
			}
			return res
		}
		for _, text := range []string{"a1b2c3d4", "A1B2C3D4"} {
			if g := searchGUIDs(run(both, text)); len(g) != 1 || g[0] != hGUID(1, 2) {
				t.Errorf("holder of the permission searching %q: %v", text, g)
			}
			if r := run(readOnly, text); len(r.Hits) != 0 {
				t.Errorf("a directory.read caller found a key ID (%q): %v", text, searchGUIDs(r))
			}
		}
		// same counts as the world without key-ID keys
		with := run(readOnly, "a1b2c3d4")
		if err := e.exec(e.a, `DELETE FROM public.inventory_search_keys WHERE key_kind = 16`); err != nil {
			t.Fatal(err)
		}
		without := run(readOnly, "a1b2c3d4")
		if !reflect.DeepEqual(with, without) {
			t.Errorf("the read-only response differs with and without key-ID keys:\n%+v\n%+v", with, without)
		}
	}
}
