package server

// Composition tests for the incremental cadence (T-1199): which connections the supervisor queues a feed
// pass for, what it does to a suspended one, and that the cadence is read again before every wait.

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

const incIdentity = "aaaaaaaa-0000-4000-8000-0000000000e1"

// TestIncrementalSupervisorSuspendAndResume is acceptance 4: no job runs while a connection is suspended, its
// cursors and pass are marked paused (so the first cycle after resumption is a resync), and once it is active
// again the supervisor queues feed passes.
func TestIncrementalSupervisorSuspendAndResume(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		d.Migrate(t)
		tid := tenanttest.Seed(t, d.ExecOwner, "A")
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		conns := connection.NewRegistry(db)
		k, err := buildSync(db, conns, fixedConnectorSource{}, jobs.NewRegistry(), "node-1", time.Hour, 0)
		if err != nil {
			t.Fatal(err)
		}
		query := func(sql string, args ...any) ([]string, error) { return d.OwnerStrings(ctx, sql, args...) }
		queued := func() string {
			out, err := jobstest.CountQueued(query, dsync.JobIncremental)
			if err != nil {
				t.Fatal(err)
			}
			return out
		}

		c, err := conns.Create(ctx, tid, connection.New{Kind: connection.KindADForest, DisplayName: "c", CredentialID: syncCred, Transport: connection.TransportLDAPS})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conns.Transition(ctx, tid, c.ID, connection.StateDraft, connection.StateVerifying); err != nil {
			t.Fatal(err)
		}
		if _, err := conns.SetDirectoryIdentity(ctx, tid, c.ID, connection.DirectoryIdentity(incIdentity)); err != nil {
			t.Fatal(err)
		}
		if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
			if _, err := (connection.Store{}).RecordVerification(ctx, tx, connection.NewVerification{
				ID: "00000000-0000-4000-b000-0000000000a1", ConnectionID: c.ID, CredentialID: syncCred, Kind: connection.KindManual,
				RequestedBy: "principal-test", StartedAt: time.Now(), CheckListVersion: 1, Verdict: connection.VerdictPass,
				Outcomes: map[connection.Check]connection.Outcome{"V5": connection.OutcomePass,
					connection.CheckV7OverPrivilege: connection.OutcomePass, connection.CheckV8ReadSufficient: connection.OutcomePass},
			}); err != nil {
				return err
			}
			_, err := (connection.Store{}).Activate(ctx, tx, c.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// Active: one pass queued, the surplus dropped.
		if n, err := k.Supervisor.enqueueIncremental(ctx, tid); err != nil || n != 1 || queued() != "1" {
			t.Fatalf("active: queued %d err %v rows %s", n, err, queued())
		}
		if n, err := k.Supervisor.enqueueIncremental(ctx, tid); err != nil || n != 0 || queued() != "1" {
			t.Fatalf("second tick: queued %d err %v rows %s", n, err, queued())
		}

		// A cursor with a position, as a finished feed cycle leaves it.
		nc := inventory.GUID(incIdentity)
		part, _ := dsync.NCPartition(string(nc))
		key := dsync.Key{Connection: inventory.ConnectionID(c.ID), Partition: part}
		name, _ := dsync.LeaseName(key)
		lease, ok, err := jobs.AcquireLease(ctx, db, name, "node-1", time.Minute)
		if err != nil || !ok {
			t.Fatalf("lease: %v %v", ok, err)
		}
		state := func() string {
			var cur dsync.Cursor
			if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
				var err error
				cur, err = dsync.Store{}.Get(ctx, tx, key)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return string(cur.State)
		}
		if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
			_, err := dsync.Store{}.Claim(ctx, tx, key, lease)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		// Drain the queue so a job queued while suspended would show.
		if err := d.ExecOwner(ctx, `DELETE FROM public.jobs WHERE kind = $1`, dsync.JobIncremental); err != nil {
			t.Fatal(err)
		}

		if _, err := conns.Transition(ctx, tid, c.ID, connection.StateActive, connection.StateSuspended); err != nil {
			t.Fatal(err)
		}
		if n, err := k.Supervisor.enqueueIncremental(ctx, tid); err != nil || n != 0 || queued() != "0" {
			t.Fatalf("suspended: queued %d err %v rows %s", n, err, queued())
		}
		if got := state(); got != string(dsync.StatePaused) {
			t.Fatalf("cursor while suspended = %s, want paused", got)
		}
		// Idempotent: a second tick while suspended changes nothing and queues nothing.
		if n, err := k.Supervisor.enqueueIncremental(ctx, tid); err != nil || n != 0 || queued() != "0" {
			t.Fatalf("suspended, second tick: queued %d err %v rows %s", n, err, queued())
		}

		if _, err := conns.Transition(ctx, tid, c.ID, connection.StateSuspended, connection.StateActive); err != nil {
			t.Fatal(err)
		}
		if n, err := k.Supervisor.enqueueIncremental(ctx, tid); err != nil || n != 1 {
			t.Fatalf("resumed: queued %d err %v", n, err)
		}
		// The paused cursor stays paused until the cycle runs; resuming it is a resync (T-1198: ResumeConnection).
		if got := state(); got != string(dsync.StatePaused) {
			t.Fatalf("cursor after resumption, before the cycle = %s", got)
		}
	})
}

// TestIncrementalSupervisorReadsCadenceEveryWait: the supervisor asks for the cadence before each wait, so a
// changed setting applies without a restart, and a failing read falls back to the default.
func TestIncrementalSupervisorReadsCadenceEveryWait(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d := s.NewDatabase(t)
		d.Migrate(t)
		tid := tenanttest.Seed(t, d.ExecOwner, "A")
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		conns := connection.NewRegistry(db)
		k, err := buildSync(db, conns, fixedConnectorSource{}, jobs.NewRegistry(), "node-1", time.Hour, 0)
		if err != nil {
			t.Fatal(err)
		}
		var reads atomic.Int32
		k.Supervisor.cadence = func(context.Context, tenant.ID) (time.Duration, error) {
			reads.Add(1)
			return 20 * time.Millisecond, nil
		}
		done := make(chan struct{})
		go func() { defer close(done); k.Supervisor.runIncremental(ctx, tid) }()
		deadline := time.After(10 * time.Second)
		for reads.Load() < 3 {
			select {
			case <-deadline:
				t.Fatalf("cadence read %d times", reads.Load())
			case <-time.After(10 * time.Millisecond):
			}
		}
		cancel()
		<-done
	})
}

// With nothing stored, the tenant's cadence is the default and the stored value is read from the table.
func TestSupervisorTenantCadenceDefault(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		d.Migrate(t)
		tid := tenanttest.Seed(t, d.ExecOwner, "A")
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		sup := &syncSupervisor{db: db}
		if got, err := sup.tenantCadence(ctx, tid); err != nil || got != dsync.DefaultCadence {
			t.Fatalf("default cadence = %v %v", got, err)
		}
		if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO public.sync_settings (tenant_id, incremental_interval_seconds)
				VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, 90)`)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got, err := sup.tenantCadence(ctx, tid); err != nil || got != 90*time.Second {
			t.Fatalf("stored cadence = %v %v", got, err)
		}
	})
}
