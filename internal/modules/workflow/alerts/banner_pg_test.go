package alerts

import (
	"context"
	"testing"

	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// The banner flag follows the last change: a reduction sets LastChange().Reduced, and a later widening
// clears it, so the banner does not stay up after alerting was restored.
func TestLastChangeReducedFollowsTheLastChange(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, server *storetest.Server) {
		ctx := context.Background()
		d := server.NewMigratedDatabase(t)
		a := tenanttest.Seed(t, d.ExecOwner, "A")
		db, err := dbstore.Open(ctx, dbstore.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		must := func(f func(context.Context, dbstore.Tx) error) {
			t.Helper()
			if err := db.WithTenant(ctx, a, f); err != nil {
				t.Fatal(err)
			}
		}
		id := func() string { return tenanttest.NewID(t).String() }
		actor, admin := id(), id()
		must(func(ctx context.Context, tx dbstore.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO public.authn_accounts (tenant_id, id, kind, display_name, created_by) VALUES ($1::uuid, $2::uuid, 'local', 'x', 'system')`, a.String(), actor)
			return err
		})
		log, mails := &sink{}, &queued{}
		mail := Mail{Deliveries: mails, Configured: func(context.Context, dbstore.Tx) (bool, error) { return true, nil }}
		notice := Notice{Mail: mail, Holders: fixedHolders{admins: []string{actor, admin}, owners: []string{actor}}, AdminPermission: "workflow.admin"}
		set := func(next Settings) {
			t.Helper()
			must(func(ctx context.Context, tx dbstore.Tx) error {
				return SetSettings(ctx, tx, log, notice, id(), a.String(), actor, next, true)
			})
		}
		last := func() *Change {
			t.Helper()
			var c *Change
			must(func(ctx context.Context, tx dbstore.Tx) (err error) {
				c, err = LastChange(ctx, tx, a.String())
				return err
			})
			return c
		}
		if c := last(); c != nil {
			t.Fatalf("a tenant never changed has a last change: %+v", c)
		}
		set(Settings{AlertsEnabled: false, NotifyAdmins: true, EmailEnabled: true})
		if c := last(); c == nil || !c.Reduced || c.By != actor {
			t.Fatalf("after a reduction: %+v, want Reduced by the actor", c)
		}
		set(Settings{AlertsEnabled: true, NotifyAdmins: true, EmailEnabled: true})
		if c := last(); c == nil || c.Reduced {
			t.Fatalf("after widening again: %+v, want Reduced false", c)
		}
	})
}
