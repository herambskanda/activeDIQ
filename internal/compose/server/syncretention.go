package server

import (
	"context"
	"fmt"
	"time"

	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// startSyncRetention registers sync.cycles.retention (T-1200, DM-26 I4) next to sync.full and seeds the
// install tenant's daily cadence in its own transaction. The job re-arms itself 24 hours on and the seed is
// keyed by day, so running this on every boot, or on several nodes, leaves one cadence.
func startSyncRetention(ctx context.Context, db *store.DB, jreg *jobs.Registry, tid tenant.ID) error {
	r := dsync.Retention{Jobs: jreg}
	if err := jreg.Register(r.Kind()); err != nil {
		return fmt.Errorf("server: sync retention job: %w", err)
	}
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := db.WithTenant(sctx, tid, func(ctx context.Context, tx store.Tx) error {
		return r.Schedule(ctx, tx, tid)
	}); err != nil {
		return fmt.Errorf("server: schedule sync retention: %w", err)
	}
	return nil
}
