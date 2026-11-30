package server

import (
	"context"
	"testing"
	"time"

	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const (
	retConn  = "00000000-0000-4000-8000-0000000000c1"
	retPart  = "11111111-2222-4333-8444-555555555555"
	retDSA   = "11111111-2222-4333-8444-5555555555d5"
	retCycle = `INSERT INTO public.sync_cycles (tenant_id, id, connection_id, partition, kind, started_at, completed_at, data_as_of, objects_read, result, cause)
	VALUES (current_setting('app.tenant_id')::uuid, gen_random_uuid(), $1::uuid, $2, 'incremental', $3::timestamptz - interval '1 minute', $3,
	  CASE WHEN $4 = 'complete' THEN $3::timestamptz END, 1, $4, CASE WHEN $4 = 'complete' THEN NULL ELSE 'H2' END)`
	retObs = `INSERT INTO public.dc_observations (tenant_id, connection_id, dsa_guid, observed_at, cycle_id, reachable)
	SELECT tenant_id, connection_id, $2::uuid, completed_at, id, true FROM public.sync_cycles WHERE connection_id = $1::uuid AND completed_at = $3::timestamptz`
)

// TestSyncRetentionRunsOnTheServer is T-1304 acceptance 1: the composition root registers
// sync.cycles.retention and seeds one cadence per boot; on a running worker the job purges a tenant's old
// failed rows, keeps the newest complete row with its observations, and re-arms itself 24 h on.
func TestSyncRetentionRunsOnTheServer(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newThrottleRig(t, s)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		now := time.Now().UTC().Truncate(time.Second)
		day := 24 * time.Hour
		if err := r.db.WithTenant(ctx, r.a, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO public.connections (tenant_id, id, kind, display_name, credential_id, transport_security)
				VALUES ($1::uuid, $2::uuid, 'ad_forest', 'c', $2::uuid, 'ldaps')`, r.a.String(), retConn); err != nil {
				return err
			}
			for _, d := range []struct {
				res string
				age time.Duration
			}{{"complete", 45 * day}, {"failed", 50 * day}, {"failed", 46 * day}} {
				at := now.Add(-d.age)
				if _, err := tx.Exec(ctx, retCycle, retConn, retPart, at, d.res); err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, retObs, retConn, retDSA, at); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		count := func(q string) string {
			t.Helper()
			v, err := r.adminStrings(q)
			if err != nil || len(v) != 1 {
				t.Fatalf("%s: %v %v", q, v, err)
			}
			return v[0]
		}

		// A restart registers into a fresh registry and seeds again: still one cadence.
		if err := startSyncRetention(ctx, r.db, jobs.NewRegistry(), r.a); err != nil {
			t.Fatal(err)
		}
		jreg := jobs.NewRegistry()
		if err := startSyncRetention(ctx, r.db, jreg, r.a); err != nil {
			t.Fatal(err)
		}
		if v, err := jobstest.CountQueued(r.adminStrings, dsync.RetentionJobKind); err != nil || v != "1" {
			t.Fatalf("queued retention jobs = %q, %v; want exactly one after two starts", v, err)
		}

		w, err := jobs.NewWorker(r.db, jreg, jobs.WorkerConfig{Holder: "node-1", PollMin: 10 * time.Millisecond, PollMax: 20 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		deadline := time.Now().Add(15 * time.Second)
		for count(`SELECT count(*)::text FROM public.sync_cycles WHERE result = 'failed'`) != "0" {
			if time.Now().After(deadline) {
				t.Fatal("the retention job did not run: old failed rows are still there")
			}
			time.Sleep(50 * time.Millisecond)
		}
		// The successor is queued before the worker is stopped.
		for v, err := jobstest.CountQueuedBeyond(r.adminStrings, dsync.RetentionJobKind, "23 hours"); err != nil || v != "1"; v, err = jobstest.CountQueuedBeyond(r.adminStrings, dsync.RetentionJobKind, "23 hours") {
			if time.Now().After(deadline) {
				t.Fatal("the job did not re-arm itself 24 h on")
			}
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
		<-done

		if n := count(`SELECT count(*)::text FROM public.sync_cycles WHERE result = 'complete'`); n != "1" {
			t.Errorf("complete rows = %s, want the newest kept", n)
		}
		if n := count(`SELECT count(*)::text FROM public.dc_observations`); n != "1" {
			t.Errorf("observations = %s, want only the kept row's", n)
		}
	})
}
