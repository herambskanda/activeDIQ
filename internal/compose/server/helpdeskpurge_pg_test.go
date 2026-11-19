package server

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/helpdesk"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// T-2147 AC2: request keys older than 24 hours are purged by the registered job, a newer key and another
// tenant's key are left alone, a restart still leaves one cadence, and the job queues its successor.
func TestHelpdeskRequestKeyPurgeJob(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newThrottleRig(t, s)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		now := time.Now().UTC()
		put := func(ten tenant.ID, key string, age time.Duration) {
			t.Helper()
			err := r.db.WithTenant(ctx, ten, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO public.helpdesk_request_keys (tenant_id, technician_id, operation, idem_key, request_mac, created_at)
VALUES ($1::uuid, 'tech-1', 'issue', $2, $3, $4)`, ten.String(), key, throttleKeyOf(key), now.Add(-age))
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		count := func(ten tenant.ID) (n int) {
			t.Helper()
			if err := r.db.WithTenant(context.Background(), ten, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(*) FROM public.helpdesk_request_keys`).Scan(&n)
			}); err != nil {
				t.Fatal(err)
			}
			return n
		}
		put(r.a, "old-key-0001", 25*time.Hour)
		put(r.a, "new-key-0001", 23*time.Hour)
		put(r.b, "old-key-0002", 48*time.Hour)

		v := &helpdesk.Verifier{DB: r.db}
		// A restart registers into a fresh registry and seeds again: still one cadence.
		if err := startHelpdeskPurge(ctx, r.db, jobs.NewRegistry(), v, r.a); err != nil {
			t.Fatal(err)
		}
		jreg := jobs.NewRegistry()
		if err := startHelpdeskPurge(ctx, r.db, jreg, v, r.a); err != nil {
			t.Fatal(err)
		}
		if n, err := jobstest.CountQueued(r.adminStrings, jobHelpdeskKeyPurge); err != nil || n != "1" {
			t.Fatalf("queued purge jobs = %q, %v; want one after two starts", n, err)
		}
		w, err := jobs.NewWorker(r.db, jreg, jobs.WorkerConfig{Holder: "node-1", PollMin: 10 * time.Millisecond, PollMax: 20 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		deadline := time.Now().Add(15 * time.Second)
		for count(r.a) != 1 {
			if time.Now().After(deadline) {
				t.Fatal("the purge job did not run: the 25-hour-old key is still there")
			}
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
		<-done
		if got := count(r.b); got != 1 {
			t.Errorf("another tenant's key was touched: %d rows", got)
		}
		if n, err := jobstest.CountQueued(r.adminStrings, jobHelpdeskKeyPurge); err != nil || n != "1" {
			t.Errorf("queued purge jobs after a run = %q, %v; want its successor", n, err)
		}
	})
}
