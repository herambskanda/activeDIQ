package helpdesk

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/jobs/jobstest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// T-2147 AC2: request keys older than 24 hours are purged by the contributed job, a newer key and another
// tenant's key are left alone, a restart still leaves one cadence, and the job queues its successor.
func TestHelpdeskRequestKeyPurgeJob(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		d := s.NewDatabase(t)
		d.Migrate(t)
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		a, b := tenanttest.Seed(t, d.ExecOwner, "A"), tenanttest.Seed(t, d.ExecOwner, "B")
		now := time.Now().UTC()
		put := func(ten tenant.ID, key string, age time.Duration) {
			t.Helper()
			mac := sha256.Sum256([]byte(key))
			err := db.WithTenant(ctx, ten, func(ctx context.Context, tx store.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO public.helpdesk_request_keys (tenant_id, technician_id, operation, idem_key, request_mac, created_at)
VALUES ($1::uuid, 'tech-1', 'issue', $2, $3, $4)`, ten.String(), key, mac[:], now.Add(-age))
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		count := func(ten tenant.ID) (n int) {
			t.Helper()
			if err := db.WithTenant(context.Background(), ten, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(*) FROM public.helpdesk_request_keys`).Scan(&n)
			}); err != nil {
				t.Fatal(err)
			}
			return n
		}
		put(a, "old-key-0001", 25*time.Hour)
		put(a, "new-key-0001", 23*time.Hour)
		put(b, "old-key-0002", 48*time.Hour)
		query := func(sql string, args ...any) ([]string, error) {
			c, err := d.Admin(context.Background())
			if err != nil {
				return nil, err
			}
			defer c.Close(context.Background())
			rows, err := c.Query(context.Background(), sql, args...)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			var out []string
			for rows.Next() {
				var v string
				if err := rows.Scan(&v); err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			return out, rows.Err()
		}

		v := &Verifier{DB: db}
		start := func(reg *jobs.Registry) {
			t.Helper()
			job, _, err := purgeJob(reg, v, purgeInterval, time.Now)
			if err != nil {
				t.Fatal(err)
			}
			if err := reg.Register(job.Kind); err != nil {
				t.Fatal(err)
			}
			if err := db.WithTenant(ctx, a, func(ctx context.Context, tx store.Tx) error { return job.Seed(ctx, tx, a) }); err != nil {
				t.Fatal(err)
			}
		}
		start(jobs.NewRegistry()) // a restart registers into a fresh registry and seeds again: still one cadence
		jreg := jobs.NewRegistry()
		start(jreg)
		if n, err := jobstest.CountQueued(query, jobHelpdeskKeyPurge); err != nil || n != "1" {
			t.Fatalf("queued purge jobs = %q, %v; want one after two starts", n, err)
		}
		w, err := jobs.NewWorker(db, jreg, jobs.WorkerConfig{Holder: "node-1", PollMin: 10 * time.Millisecond, PollMax: 20 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- w.Run(ctx) }()
		deadline := time.Now().Add(15 * time.Second)
		for count(a) != 1 {
			if time.Now().After(deadline) {
				t.Fatal("the purge job did not run: the 25-hour-old key is still there")
			}
			time.Sleep(50 * time.Millisecond)
		}
		cancel()
		<-done
		if got := count(b); got != 1 {
			t.Errorf("another tenant's key was touched: %d rows", got)
		}
		if n, err := jobstest.CountQueued(query, jobHelpdeskKeyPurge); err != nil || n != "1" {
			t.Errorf("queued purge jobs after a run = %q, %v; want its successor", n, err)
		}
	})
}
