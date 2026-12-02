package server

import (
	"bytes"
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

func roleCounts(t *testing.T, db *store.DB, tn tenant.ID) (roles, perms, custom int) {
	t.Helper()
	err := db.WithTenant(context.Background(), tn, func(ctx context.Context, tx store.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.authz_roles WHERE tenant_id = $1::uuid AND built_in`, tn.String()).Scan(&roles); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.authz_role_permissions p JOIN public.authz_roles r ON r.tenant_id = p.tenant_id AND r.id = p.role_id
WHERE p.tenant_id = $1::uuid AND r.built_in`, tn.String()).Scan(&perms); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM public.authz_roles WHERE tenant_id = $1::uuid AND NOT built_in`, tn.String()).Scan(&custom)
	})
	if err != nil {
		t.Fatal(err)
	}
	return
}

func wantBuiltIns() (roles, perms int) {
	for _, r := range rbac.BuiltInRoles() {
		roles++
		perms += len(r.Permissions)
	}
	return
}

// T-2556 rules 1, 2, 4, 5: boot seeds the built-in roles with nobody having claimed the install, a later
// boot restores a missing permission without duplicating anything or touching a custom role, and
// EachTenant seeds every tenant in its own context.
func TestBootstrapSeedsBuiltInRoles(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		d.Migrate(t)
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		ch := audit.NewChainer(db)
		boot := func() tenant.ID {
			id, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jobs.NewRegistry())
			if err != nil {
				t.Fatalf("bootstrapTenant: %v", err)
			}
			return id
		}
		wr, wp := wantBuiltIns()
		tn := boot()
		if r, p, c := roleCounts(t, db, tn); r != wr || p != wp || c != 0 {
			t.Fatalf("after first boot: %d roles, %d permissions, %d custom; want %d, %d, 0", r, p, c, wr, wp)
		}
		// An upgrade: a permission is missing from a built-in role, and the tenant has a custom role.
		err = db.WithTenant(ctx, tn, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, `DELETE FROM public.authz_role_permissions WHERE ctid IN (SELECT ctid FROM public.authz_role_permissions WHERE tenant_id = $1::uuid LIMIT 1)`, tn.String()); err != nil {
				return err
			}
			var id string
			if err := tx.QueryRow(ctx, `INSERT INTO public.authz_roles (tenant_id, role_name, built_in, tier) VALUES ($1::uuid, 'custom-ops', false, 2) RETURNING id::text`, tn.String()).Scan(&id); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO public.authz_role_permissions (tenant_id, role_id, permission) VALUES ($1::uuid, $2::uuid, 'directory.read')`, tn.String(), id)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, p, _ := roleCounts(t, db, tn); p != wp-1 {
			t.Fatalf("setup removed %d permissions; want 1", wp-p)
		}
		if again := boot(); again != tn {
			t.Fatalf("second boot changed tenant: %s vs %s", again, tn)
		}
		if r, p, c := roleCounts(t, db, tn); r != wr || p != wp || c != 1 {
			t.Fatalf("after upgrade boot: %d roles, %d permissions, %d custom; want %d, %d, 1", r, p, c, wr, wp)
		}
		var customPerms int
		if err := db.WithTenant(ctx, tn, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.authz_role_permissions p JOIN public.authz_roles r ON r.tenant_id = p.tenant_id AND r.id = p.role_id
WHERE r.role_name = 'custom-ops'`).Scan(&customPerms)
		}); err != nil || customPerms != 1 {
			t.Fatalf("custom role permissions = %d, %v; want 1", customPerms, err)
		}

		// Rule 2: further tenants, each seeded in its own context and none leaking into another.
		caps := capability.NewSet(capability.TenantProvisioning)
		var others []tenant.ID
		for _, k := range []string{"k1", "k2"} {
			r, err := provision.NewTenant(ctx, caps, db, "Other "+k, k)
			if err != nil {
				t.Fatal(err)
			}
			others = append(others, r.Tenant)
			if r, _, _ := roleCounts(t, db, r.Tenant); r != 0 {
				t.Fatalf("tenant %s has %d built-in roles before seeding", k, r)
			}
		}
		if err := provision.EachTenant(ctx, db, rbac.SeedBuiltIns); err != nil {
			t.Fatal(err)
		}
		for _, o := range append(others, tn) {
			if r, p, _ := roleCounts(t, db, o); r != wr || p != wp {
				t.Fatalf("tenant %s: %d roles, %d permissions; want %d, %d", o, r, p, wr, wp)
			}
		}
	})
}

// T-2556 rule 3: tenant provisioning runs the built-in role seed (the same initialiser list TenantProvision uses).
func TestTenantProvisionInitialisersSeedRoles(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		d.Migrate(t)
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		r, err := provisionTenant(ctx, capability.NewSet(capability.TenantProvisioning), db, kek, "Acme", "k")
		if err != nil {
			t.Fatal(err)
		}
		wr, wp := wantBuiltIns()
		if ro, p, _ := roleCounts(t, db, r.Tenant); ro != wr || p != wp {
			t.Fatalf("provisioned tenant: %d roles, %d permissions; want %d, %d", ro, p, wr, wp)
		}
	})
}
