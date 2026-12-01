package provision

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var withCap = capability.NewSet(capability.TenantProvisioning)

// Acceptance 1: only a process with the capability provisions; the refusal comes before any SQL.
func TestNewTenantNeedsTheCapability(t *testing.T) {
	for _, caps := range []capability.Set{nil, capability.NewSet(), capability.NewSet(capability.DirectoryAD)} {
		if _, err := NewTenant(context.Background(), caps, nil, "Acme", "k"); !errors.Is(err, ErrCapabilityDisabled) {
			t.Errorf("NewTenant(%v) = %v; want ErrCapabilityDisabled", caps, err)
		}
	}
}

func TestNewTenantRejectsBadInput(t *testing.T) {
	long := strings.Repeat("x", 201)
	for _, n := range []string{"", "  ", "a\x00b", "\xff", long} {
		if _, err := NewTenant(context.Background(), withCap, nil, n, "k"); !errors.Is(err, ErrInvalidName) {
			t.Errorf("name %q = %v; want ErrInvalidName", n, err)
		}
		if _, err := NewTenant(context.Background(), withCap, nil, "Acme", n); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("key %q = %v; want ErrInvalidKey", n, err)
		}
	}
}

// Acceptance 1: a new tenant per key, a repeat of a key answers the same tenant, the initialisers run in the
// tenant's own transaction, and FirstRun's tenant is untouched.
func TestNewTenantProvisionsIdempotently(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewDatabase(t)
		d.Migrate(t)
		db := open(t, d)
		ctx := context.Background()
		var sawTenant []string
		init := func(ctx context.Context, tx store.Tx, id tenant.ID) error {
			var got string
			if err := tx.QueryRow(ctx, `SELECT current_setting('app.tenant_id', true)`).Scan(&got); err != nil {
				return err
			}
			sawTenant = append(sawTenant, got)
			return nil
		}
		first, err := FirstRun(ctx, db, "Home")
		if err != nil {
			t.Fatal(err)
		}
		a, err := NewTenant(ctx, withCap, db, "Acme", "order-1", init)
		if err != nil || !a.Created || a.Tenant.IsZero() || a.Tenant == first.Tenant {
			t.Fatalf("first provision = %+v, %v; want a new created tenant", a, err)
		}
		again, err := NewTenant(ctx, withCap, db, "Other name", "order-1", init)
		if err != nil || again.Created || again.Tenant != a.Tenant {
			t.Fatalf("repeat = %+v, %v; want the same tenant, not created", again, err)
		}
		b, err := NewTenant(ctx, withCap, db, "Beta", "order-2")
		if err != nil || !b.Created || b.Tenant == a.Tenant {
			t.Fatalf("second key = %+v, %v", b, err)
		}
		if n, _ := countTenants(t, d); n != 3 {
			t.Fatalf("%d tenants; want 3 (first run + two keys)", n)
		}
		if len(sawTenant) != 2 || sawTenant[0] != a.Tenant.String() || sawTenant[1] != a.Tenant.String() {
			t.Fatalf("initialiser contexts %v; want two runs as tenant %s", sawTenant, a.Tenant)
		}
	})
}

func TestNewTenantConcurrentSameKeyCreatesOne(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewDatabase(t)
		d.Migrate(t)
		db := open(t, d)
		var wg sync.WaitGroup
		results := make([]Result, 8)
		errs := make([]error, 8)
		for i := range results {
			wg.Add(1)
			go func() {
				defer wg.Done()
				results[i], errs[i] = NewTenant(context.Background(), withCap, db, "Acme", "order-1")
			}()
		}
		wg.Wait()
		created := 0
		for i, r := range results {
			if errs[i] != nil {
				t.Fatal(errs[i])
			}
			if r.Created {
				created++
			}
			if r.Tenant != results[0].Tenant {
				t.Fatalf("callers disagree on the tenant: %s and %s", r.Tenant, results[0].Tenant)
			}
		}
		if n, _ := countTenants(t, d); n != 1 || created != 1 {
			t.Fatalf("%d tenants, %d creators; want 1 and 1", n, created)
		}
	})
}

// A failed initialiser leaves the tenant; the same call completes it.
func TestNewTenantRetryCompletesInitialisation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewDatabase(t)
		d.Migrate(t)
		db := open(t, d)
		boom := errors.New("init failed")
		r1, err := NewTenant(context.Background(), withCap, db, "Acme", "k", func(context.Context, store.Tx, tenant.ID) error { return boom })
		if !errors.Is(err, boom) || r1.Tenant.IsZero() {
			t.Fatalf("= %+v, %v; want the initialiser's error and the tenant", r1, err)
		}
		ran := 0
		r2, err := NewTenant(context.Background(), withCap, db, "Acme", "k", func(context.Context, store.Tx, tenant.ID) error { ran++; return nil })
		if err != nil || r2.Created || r2.Tenant != r1.Tenant || ran != 1 {
			t.Fatalf("retry = %+v, %v (ran %d)", r2, err, ran)
		}
	})
}
