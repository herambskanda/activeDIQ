package server

import (
	"bytes"
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-0245: the server composes connection.Service and registers the scheduled rights check in the job
// registry its worker runs; wiring the same registry twice is refused rather than shadowed.
func TestBuildConnectionsRegistersTheScheduledCheck(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		jreg, ch := jobs.NewRegistry(), audit.NewChainer(e.db) // the chainer installs its hook once per store
		k, err := buildConnections(e.db, ch, directoryFacts(nil), jreg)
		if err != nil || k.Service == nil || k.Jobs == nil {
			t.Fatalf("buildConnections: %+v %v", k, err)
		}
		if _, ok := jreg.Lookup(connection.JobScheduledCheck); !ok {
			t.Fatal("connection.scheduled_check is not registered")
		}
		if _, err := buildConnections(e.db, ch, directoryFacts(nil), jreg); err == nil {
			t.Fatal("a second registration must be refused")
		}
	})
}

// A first draft stranded in verifying has no activation to schedule the check, so boot sweeps it and
// seeds the cadence.
func TestBootSweepsAStrandedDraftWithNoActiveConnection(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewMigratedDatabase(t)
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
		ten, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jobs.NewRegistry(), nil)
		if err != nil {
			t.Fatal(err)
		}
		jreg := jobs.NewRegistry()
		k, err := buildConnections(db, ch, directoryFacts(nil), jreg)
		if err != nil {
			t.Fatal(err)
		}
		reg := connection.NewRegistry(db)
		c, err := reg.Create(ctx, ten, connection.New{Kind: connection.KindADForest, DisplayName: "corp",
			CredentialID: "11111111-1111-4111-8111-111111111111", Transport: connection.TransportLDAPS})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reg.Transition(ctx, ten, c.ID, connection.StateDraft, connection.StateVerifying); err != nil {
			t.Fatal(err)
		}
		if err := db.WithTenant(ctx, ten, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE public.connections SET updated_at = now() - interval '1 hour' WHERE id = $1::uuid`, string(c.ID))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if err := startConnectionChecks(ctx, db, k, ten); err != nil {
			t.Fatal(err)
		}
		if got, err := reg.Get(ctx, ten, c.ID); err != nil || got.State != connection.StateDraft || got.LastVerificationID == "" {
			t.Fatalf("connection: %+v %v", got, err)
		}
		jobstest.MakeDue(t, d.ExecOwner, connection.JobScheduledCheck)
		if cl, err := jobs.Claim(ctx, db, jreg.Leases(), 5); err != nil || len(cl) != 1 {
			t.Fatalf("queued checks: %v %v", cl, err)
		}
	})
}
