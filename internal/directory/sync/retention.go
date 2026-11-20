// retention.go is the sync-owned retention job of DM-26 (I4): the 30-day window of sync_cycles and
// dc_observations. The window and the "newest complete row of each partition is kept" rule live in the
// database function sync_cycles_retain (migration 0094), the only deletion path; this file only runs it on a
// daily per-tenant cadence.

package sync

import (
	"context"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// RetentionJobKind is the name of the daily per-tenant retention job.
const RetentionJobKind = "sync.cycles.retention"

// Retention is the retention job. The composition root registers Kind and seeds Schedule per tenant.
type Retention struct {
	// Jobs enqueues the next run. Required by Schedule and by the job's own re-arming.
	Jobs *jobs.Registry
	// Clock is the time source for the cadence; nil is time.Now.
	Clock func() time.Time
}

func (r Retention) now() time.Time {
	if r.Clock != nil {
		return r.Clock()
	}
	return time.Now()
}

// Kind is the daily per-tenant job. It deletes in the tenant's own transaction and re-arms itself 24 hours
// on, keyed by day, so seeding it on every boot leaves one cadence (the pattern of reports.retention).
func (r Retention) Kind() jobs.Kind {
	return jobs.Kind{
		Name: RetentionJobKind, Timeout: 10 * time.Minute, Mode: jobs.ModeManagedTx,
		RunManaged: func(ctx context.Context, tx jobs.TenantTx, c jobs.Claimed) error {
			return tx.Run(ctx, func(ctx context.Context, t store.Tx) error {
				if _, err := (Cycles{}).Retain(ctx, t); err != nil {
					return err
				}
				return r.schedule(ctx, t, c.Tenant, r.now().Add(24*time.Hour))
			})
		},
	}
}

// Schedule seeds the tenant's cadence in the caller's transaction; it is safe to call on every boot.
func (r Retention) Schedule(ctx context.Context, tx store.Tx, tid tenant.ID) error {
	return r.schedule(ctx, tx, tid, r.now())
}

func (r Retention) schedule(ctx context.Context, tx store.Tx, tid tenant.ID, at time.Time) error {
	_, err := r.Jobs.Enqueue(ctx, tx, jobs.Job{Kind: RetentionJobKind, Tenant: tid, Args: struct{}{},
		UniqueKey: "day:" + at.UTC().Format("2006-01-02"), RunAt: at})
	return err
}
