package server

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

const (
	osNC  = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee0"
	osPar = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee1"
	osOne = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2"
)

func osObject(t *testing.T, db *store.DB, tn tenant.ID, conn, guid, state string, complete bool, ancestry ...string) {
	t.Helper()
	err := db.WithTenant(context.Background(), tn, func(ctx context.Context, tx store.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO public.directory_objects (tenant_id, connection_id, object_guid, nc_guid, kind, object_class, ancestry, ancestry_complete, observed_at, state)
VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, 'user', 'user', $5::uuid[], $6, now(), $7)`, tn.String(), conn, guid, osNC, append([]string{}, ancestry...), complete, state) // no ancestors is {}, never NULL
		return err
	})
	if err != nil {
		t.Fatalf("fixture: %v", err)
	}
}

func osRead(t *testing.T, db *store.DB, tn tenant.ID, conn, guid string) operation.InventoryFacts {
	t.Helper()
	var out []operation.InventoryFacts
	err := db.WithTenant(context.Background(), tn, func(ctx context.Context, tx store.Tx) (err error) {
		out, err = inventoryScope{}.InventoryFacts(ctx, tx, tn, []authority.FactsQuery{{Target: authority.TargetRef{Connection: conn, GUID: guid}}})
		return err
	})
	if err != nil || len(out) != 1 {
		t.Fatalf("InventoryFacts: %v %v", out, err)
	}
	return out[0]
}

// The production scope reader is tenant-bound by row-level security: the same connection and GUID read from
// another tenant's transaction answers Found false, and each tenant reads its own row. UNRUN: needs PostgreSQL.
func TestScopeReaderTwoTenantsRLS(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := bkSetup(t, s)
		tb := tenanttest.Seed(t, e.d.ExecOwner, "B")
		cb, err := connection.NewRegistry(e.db).Create(context.Background(), tb, connection.New{Kind: connection.KindADForest, DisplayName: "b", CredentialID: bkCred, Transport: connection.TransportLDAPS})
		if err != nil {
			t.Fatal(err)
		}
		osObject(t, e.db, e.ten, e.ad, osOne, "live", true, osPar)
		osObject(t, e.db, tb, string(cb.ID), osOne, "live", true)
		if got := osRead(t, e.db, e.ten, e.ad, osOne); !got.Found || string(got.NC) != osNC || len(got.Facts.Ancestors) != 1 {
			t.Errorf("tenant A reads its own row: %+v", got)
		}
		if got := osRead(t, e.db, tb, e.ad, osOne); got.Found {
			t.Errorf("tenant B read tenant A's connection row: %+v", got)
		}
		if got := osRead(t, e.db, e.ten, string(cb.ID), osOne); got.Found {
			t.Errorf("tenant A read tenant B's connection row: %+v", got)
		}
		if got := osRead(t, e.db, tb, string(cb.ID), osOne); !got.Found || len(got.Facts.Ancestors) != 0 {
			t.Errorf("tenant B reads its own row: %+v", got)
		}
	})
}

// AncestorsComplete is the stored ancestry_complete flag AND state = 'live': a row the sync could not resolve,
// or a deleted one, decides nothing. UNRUN: needs PostgreSQL.
func TestScopeReaderUsesStoredAncestryComplete(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := bkSetup(t, s)
		const (
			full, partial, gone = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeea1", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeea2", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeea3"
		)
		osObject(t, e.db, e.ten, e.ad, full, "live", true, osPar)
		osObject(t, e.db, e.ten, e.ad, partial, "live", false, osPar)
		osObject(t, e.db, e.ten, e.ad, gone, "deleted", true, osPar)
		for guid, want := range map[string]struct{ complete, exists bool }{
			full: {true, true}, partial: {false, true}, gone: {false, false},
		} {
			got := osRead(t, e.db, e.ten, e.ad, guid)
			if !got.Found || got.Facts.AncestorsComplete != want.complete || got.Facts.Exists != want.exists {
				t.Errorf("%s: complete=%v exists=%v found=%v, want complete=%v exists=%v", guid, got.Facts.AncestorsComplete, got.Facts.Exists, got.Found, want.complete, want.exists)
			}
		}
		// An upper-case GUID and an upper-case connection id answer like the lower-case ones.
		if got := osRead(t, e.db, e.ten, strings.ToUpper(e.ad), "EEEEEEEE-EEEE-4EEE-8EEE-EEEEEEEEEEA1"); !got.Found {
			t.Error("an upper-case GUID is no spurious not-found")
		}
	})
}

// A deleted row answers LastKnown from parent_guid and the parent's current row, per tenant. UNRUN: needs PostgreSQL.
func TestScopeReaderDeletedRowLastKnownParent(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := bkSetup(t, s)
		const (
			ou, gone, orphan = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeb1", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeb2", "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeb3"
		)
		osObject(t, e.db, e.ten, e.ad, ou, "live", true, osNC)
		osObject(t, e.db, e.ten, e.ad, gone, "deleted", false)
		osObject(t, e.db, e.ten, e.ad, orphan, "deleted", false)
		err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE public.directory_objects SET parent_guid = $3::uuid
WHERE tenant_id = $1::uuid AND object_guid = $2::uuid`, e.ten.String(), gone, ou)
			return err
		})
		if err != nil {
			t.Fatalf("fixture: %v", err)
		}
		got := osRead(t, e.db, e.ten, e.ad, gone)
		if !got.Deleted || !got.LastKnown.AncestorsComplete || !slices.Equal(got.LastKnown.Ancestors, []string{ou, osNC}) || got.Facts.AncestorsComplete {
			t.Errorf("deleted under a live OU: %+v", got)
		}
		if got := osRead(t, e.db, e.ten, e.ad, orphan); !got.Deleted || got.LastKnown.AncestorsComplete {
			t.Errorf("deleted with no known parent: %+v", got)
		}
		if got := osRead(t, e.db, e.ten, e.ad, ou); got.Deleted || got.LastKnown.Exists {
			t.Errorf("a live row has no LastKnown: %+v", got)
		}
	})
}
