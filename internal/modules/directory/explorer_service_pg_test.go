package directory_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// Containers start on first use only, so the package's other tests stay database-free.
func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

const (
	svcRoot    = "00000000-0000-4000-8000-000000000001"
	svcHidden  = "00000000-0000-4000-8000-000000000002"
	svcMissing = "00000000-0000-4000-8000-000000000999"
)

type explorerPG struct {
	db    *store.DB
	a, b  tenant.ID
	conn  string
	scope *authz.ReadScope
	s     directory.ExplorerService
}

func (x explorerPG) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if err := x.db.WithTenant(context.Background(), x.a, func(ctx context.Context, tx store.Tx) error {
		_, err := tx.Exec(ctx, sql, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// object inserts a live OU of tenant A under parent; "" is a naming-context child with no ancestor.
func (x explorerPG) object(t *testing.T, id, parent, rdn string) {
	t.Helper()
	var p any
	ancestry := []string{}
	if parent != "" {
		p, ancestry = parent, []string{parent}
	}
	x.exec(t, `INSERT INTO public.directory_objects (tenant_id, connection_id, object_guid, nc_guid, kind, object_class, parent_guid, ancestry, ancestry_complete, rdn, display_name, observed_at, state)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid, $3::uuid, 'ou', 'organizationalUnit', $4::uuid, $5::uuid[], true, $6, $6, now(), 'live')`,
		x.conn, id, svcRoot, p, ancestry, rdn)
}

// explorerService is the real service over the real reader: the scope reaches svcRoot's subtree, and
// svcHidden is a live OU outside it.
func explorerService(t *testing.T, s *storetest.Server) explorerPG {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	x := explorerPG{a: tenanttest.Seed(t, d.ExecOwner, "A"), b: tenanttest.Seed(t, d.ExecOwner, "B")}
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	x.db = db
	var schema reportsql.Schema
	if err := db.WithTenant(context.Background(), x.a, func(ctx context.Context, tx store.Tx) (err error) {
		if err = tx.QueryRow(ctx, `INSERT INTO public.connections (tenant_id, kind, display_name, credential_id, transport_security)
			VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, 'ad_forest', 'c', '11111111-1111-4111-8111-111111111111', 'ldaps')
			RETURNING id::text`).Scan(&x.conn); err != nil {
			return err
		}
		schema, err = reportsql.CatalogSchema(ctx, tx)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	reader, err := inventory.NewExplorerReader(schema)
	if err != nil {
		t.Fatal(err)
	}
	x.object(t, svcRoot, "", "ou=r")
	x.object(t, svcHidden, "", "ou=hidden")
	scope := subtree(t, x.conn, svcRoot)
	x.scope = &scope
	x.s = directory.ExplorerService{DB: db, Scopes: heldScope{x.scope}, Reader: reader, Fresh: &fakeFresh{}, Cursors: explorerKey{}, Now: time.Now}
	return x
}

func TestExplorerServiceHiddenMissingAndOtherTenantAreOneAnswer(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerService(t, s)
		x.object(t, "00000000-0000-4000-8000-000000000003", svcRoot, "ou=child")
		ctx := context.Background()
		cursors, err := directory.NewExplorerCursors([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		for _, conn := range []string{"", x.conn} {
			for name, c := range map[string]struct {
				tid    tenant.ID
				object string
			}{"hidden": {x.a, svcHidden}, "missing": {x.a, svcMissing}, "other tenant": {x.b, svcRoot}} {
				call := explorerCallBy(c.tid, "p", c.object)
				call.Connection = conn
				if v, err := x.s.Node(ctx, call); err != inventory.ErrExplorerNotFound || v.View.Node.Object != "" || !v.AsOf.IsZero() {
					t.Errorf("%s node (connection %q): %+v %v", name, conn, v, err)
				}
				if v, err := x.s.Children(ctx, call); err != inventory.ErrExplorerNotFound || len(v.Page.Items) != 0 || v.NextCursor != "" {
					t.Errorf("%s children (connection %q): %+v %v", name, conn, v, err)
				}
				// A cursor that authenticates for exactly this request changes nothing about the answer.
				call.Cursor, err = cursors.Seal(inventory.ExplorerPosition{SortName: "ou=a", Object: svcRoot}, directory.ExplorerBinding{
					Tenant: c.tid.String(), Principal: "p", Object: c.object, Connection: conn, Scope: x.scope.Fingerprint()})
				if err != nil {
					t.Fatal(err)
				}
				if v, err := x.s.Children(ctx, call); err != inventory.ErrExplorerNotFound || len(v.Page.Items) != 0 {
					t.Errorf("%s children with a cursor (connection %q): %+v %v", name, conn, v, err)
				}
			}
		}
	})
}

func TestExplorerServicePagesLongNamesAndBindsTheCursor(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerService(t, s)
		want := []string{"00000000-0000-4000-8000-000000000011", "00000000-0000-4000-8000-000000000012", "00000000-0000-4000-8000-000000000013"}
		for i, id := range want {
			x.object(t, id, svcRoot, "ou="+strings.Repeat("n", 310)+string(rune('a'+i)))
		}
		ctx := context.Background()
		call := explorerCallBy(x.a, "p", svcRoot)
		var got []string
		var first string
		for range 2 * len(want) {
			v, err := x.s.Children(ctx, call)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range v.Page.Items {
				got = append(got, e.Object)
			}
			if v.NextCursor == "" {
				break
			}
			if first == "" {
				first = v.NextCursor
			}
			call.Cursor = v.NextCursor
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v want %v", got, want)
		}
		before := *x.scope
		for name, c := range map[string]struct {
			tid    tenant.ID
			object string
			scope  authz.ReadScope
		}{
			"another node":   {x.a, want[0], before},
			"another tenant": {x.b, svcRoot, before},
			"changed scope":  {x.a, svcRoot, subtree(t, x.conn, want[0])},
		} {
			*x.scope = c.scope
			replay := explorerCallBy(c.tid, "p", c.object)
			replay.Cursor = first
			if _, err := x.s.Children(ctx, replay); !errors.Is(err, directory.ErrExplorerCursorInvalid) {
				t.Errorf("%s: %v", name, err)
			}
		}
	})
}

func TestExplorerServiceRootsOfAnUnreachedConnectionReadNoFreshness(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerService(t, s)
		fresh := &fakeFresh{}
		x.s.Fresh = fresh
		call := explorerCallBy(x.a, "p", "")
		call.Connection = "00000000-0000-4000-8000-0000000000ff"
		if v, err := x.s.Roots(context.Background(), call); err != nil || len(v.List.Items) != 0 || fresh.asked != nil {
			t.Fatalf("%+v %v %v", v, fresh.asked, err)
		}
		call.Connection = ""
		if v, err := x.s.Roots(context.Background(), call); err != nil || len(v.List.Items) != 1 ||
			!slices.Equal(fresh.asked, []inventory.ConnectionID{inventory.ConnectionID(x.conn)}) {
			t.Fatalf("%+v %v %v", v, fresh.asked, err)
		}
	})
}
