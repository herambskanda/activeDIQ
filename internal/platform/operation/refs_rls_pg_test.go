package operation

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// operation_directory_refs is tenant-bound by row-level security: a tenant reads none of another tenant's
// refs, cannot write one for it, and recordedTarget finds only the requester's own tenant's row.
// UNRUN: needs PostgreSQL.
func TestRefsRLSTwoTenants(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		p := newPRig(t, s, rigOpt{})
		ctx := context.Background()
		tb := tenanttest.Seed(t, p.d.ExecOwner, "B")
		const (
			opA, opB = "00000000-0000-4000-8000-0000000000a1", "00000000-0000-4000-8000-0000000000b1"
			obj      = "00000000-0000-4000-8000-0000000000c1"
			conn     = "c1"
		)
		for _, o := range []struct{ tn, id string }{{p.tn.String(), opA}, {tb.String(), opB}} {
			p.exec(`INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
VALUES ($1::uuid, $2::uuid, 'ad.user.move', 1, 'console', 'u1', 'human', 'succeeded')`, o.tn, o.id)
			p.exec(`INSERT INTO public.operation_directory_refs (tenant_id, operation_id, item_no, step_no, connection_id, naming_context, object_guid, class, kind)
VALUES ($1::uuid, $2::uuid, 0, 0, $3, 'dc=example', $4::uuid, 'user', 'create')`, o.tn, o.id, conn, obj)
		}
		count := func(tn string, where string) (n int) {
			t.Helper()
			err := p.db.WithTenant(ctx, p.tn, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(*) FROM public.operation_directory_refs WHERE `+where, tn).Scan(&n)
			})
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
		// Tenant A, in its own transaction, sees its own ref and not B's, whatever the predicate asks.
		if n := count(p.tn.String(), `tenant_id = $1::uuid`); n != 1 {
			t.Errorf("own refs = %d, want 1", n)
		}
		if n := count(tb.String(), `tenant_id = $1::uuid`); n != 0 {
			t.Errorf("another tenant's refs visible = %d, want 0", n)
		}
		if n := count(obj, `object_guid = $1::uuid`); n != 1 {
			t.Errorf("one GUID in two tenants answers %d rows to tenant A, want 1", n)
		}
		// A write for another tenant is refused by the policy's WITH CHECK.
		err := p.db.WithTenant(ctx, p.tn, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO public.operation_directory_refs (tenant_id, operation_id, item_no, step_no, connection_id, naming_context, object_guid, class, kind)
VALUES ($1::uuid, $2::uuid, 1, 0, 'c1', 'dc=example', $3::uuid, 'user', 'create')`, tb.String(), opB, obj)
			return err
		})
		if err == nil {
			t.Error("tenant A wrote a ref for tenant B")
		}
	})
}
