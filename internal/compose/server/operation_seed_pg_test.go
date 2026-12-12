package server

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/provision"
)

func sweepRows(t *testing.T, e *wenv) (queued, schedules int) {
	t.Helper()
	err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.jobs WHERE kind = 'operation.sweep' AND state = 'available'`).Scan(&queued); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM public.job_schedules WHERE owner_kind = 'operation' AND owner_id = 'sweep' AND job_kind = 'operation.sweep'`).Scan(&schedules)
	})
	if err != nil {
		t.Fatal(err)
	}
	return queued, schedules
}

// The seed is what provisioning (names-only registry, no Runner) and server boot (every tenant row) both
// run: one queued sweep and one hourly restart schedule per tenant, however often it runs.
func TestOperationJobsSeededPerTenant(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		names := jobs.NewRegistry()
		if err := operation.RegisterKindNames(names); err != nil {
			t.Fatal(err)
		}
		for range 2 { // the offline command, then a boot (or a second node): idempotent
			if err := provision.EachTenant(context.Background(), e.db, seedOperationSweep(names, operation.DefaultSweepEvery)); err != nil {
				t.Fatal(err)
			}
		}
		if q, sc := sweepRows(t, e); q != 1 || sc != 1 {
			t.Fatalf("sweep jobs = %d, schedules = %d, want 1 and 1", q, sc)
		}
	})
}

// A sweep run queues its successor before it does any work, so the chain outlives the run (and a failing
// Sweep); the stored hourly schedule restarts a chain that has died through the same keyed enqueue.
func TestSweepReschedulesItself(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		reg, err := operation.NewRegistry()
		if err != nil {
			t.Fatal(err)
		}
		jreg := jobs.NewRegistry()
		if _, err := buildOperation(operation.HoldsMinter, e.db, directoryFacts(nil), allowAuthz{}, reg, nil, nil, jreg, fixedKeys{}); err != nil {
			t.Fatal(err)
		}
		if err := provision.EachTenant(context.Background(), e.db, seedOperationSweep(jreg, operation.DefaultSweepEvery)); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- runWorker(ctx, e.db, jreg, wcfg(time.Second)) }()
		eventually(t, "the seeded sweep ran and its successor is queued for a later bucket", func() bool {
			var ended, future int
			err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state IN ('completed', 'discarded')),
					count(*) FILTER (WHERE state = 'available' AND run_at > now()) FROM public.jobs WHERE kind = 'operation.sweep'`).Scan(&ended, &future)
			})
			return err == nil && ended >= 1 && future >= 1
		})
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

type clockAt struct{ at time.Time }

func (c clockAt) Now() time.Time { return c.at }

// A sweep chain that has died (no job left) is restarted within the hour by the stored schedule: the
// tick after the next hour fires the same kind and leaves one queued sweep.
func TestSweepChainRestartedByHourlySchedule(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ctx := context.Background()
		jreg := jobs.NewRegistry()
		if err := operation.RegisterKindNames(jreg); err != nil {
			t.Fatal(err)
		}
		if err := provision.EachTenant(ctx, e.db, seedOperationSweep(jreg, operation.DefaultSweepEvery)); err != nil {
			t.Fatal(err)
		}
		if err := e.d.ExecOwner(ctx, `DELETE FROM public.jobs WHERE kind = 'operation.sweep'`); err != nil { // the chain died
			t.Fatal(err)
		}
		res, err := jobs.NewSchedules(jreg, clockAt{time.Now().Add(2 * time.Hour)}).Tick(ctx, e.db, e.ten, 10)
		if err != nil || res.Fired != 1 {
			t.Fatalf("tick = %+v, %v; want one firing", res, err)
		}
		if q, _ := sweepRows(t, e); q != 1 {
			t.Fatalf("queued sweeps after the restart = %d, want 1", q)
		}
	})
}
