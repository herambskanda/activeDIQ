package rbac

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-2556: a custom role holding a built-in's name is never adopted by the seed, and a re-seed leaves
// custom roles and role assignments as they were.
func TestSeedRefusesNonBuiltInRoleWithBuiltInName(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		seed := func() error {
			return e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error { return SeedBuiltIns(ctx, tx, e.a) })
		}
		count := func(q string) (n int) {
			t.Helper()
			if err := e.exec(t, e.a, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, q, e.a.String()).Scan(&n)
			}); err != nil {
				t.Fatal(err)
			}
			return n
		}
		// Assignments survive a re-seed.
		if err := seed(); err != nil {
			t.Fatal(err)
		}
		e.assign(t, e.a, "helpdesk-operator", "55555555-5555-4555-8555-555555555555", nil, "active")
		const assigns = `SELECT count(*) FROM public.authz_assignments WHERE tenant_id = $1::uuid`
		before := count(assigns)
		if err := seed(); err != nil {
			t.Fatal(err)
		}
		if after := count(assigns); after != before || before != 1 {
			t.Fatalf("assignments %d -> %d; want 1 unchanged", before, after)
		}

		// A custom role named like a built-in, at another tier, in a tenant not yet seeded.
		if err := e.exec(t, e.b, func(ctx context.Context, tx store.Tx) error {
			var id string
			if err := tx.QueryRow(ctx, `INSERT INTO public.authz_roles (tenant_id, role_name, built_in, tier) VALUES ($1::uuid, 'platform-administrator', false, 2) RETURNING id::text`, e.b.String()).Scan(&id); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO public.authz_role_permissions (tenant_id, role_id, permission) VALUES ($1::uuid, $2::uuid, 'directory.read')`, e.b.String(), id)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		err := e.db.WithTenant(context.Background(), e.b, func(ctx context.Context, tx store.Tx) error { return SeedBuiltIns(ctx, tx, e.b) })
		if !errors.Is(err, ErrBuiltInConflict) {
			t.Fatalf("seed error = %v; want ErrBuiltInConflict", err)
		}
		var n int
		if err := e.exec(t, e.b, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.authz_role_permissions p JOIN public.authz_roles r ON r.tenant_id = p.tenant_id AND r.id = p.role_id
WHERE r.tenant_id = $1::uuid AND r.role_name = 'platform-administrator'`, e.b.String()).Scan(&n)
		}); err != nil || n != 1 {
			t.Fatalf("custom role permissions = %d, %v; want 1 unchanged", n, err)
		}
	})
}
