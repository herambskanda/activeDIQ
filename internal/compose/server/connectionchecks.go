package server

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// startConnectionChecks seeds the install tenant's connection.scheduled_check cadence at boot and sweeps
// runs already stranded in verifying. Activation also schedules the check, but a first draft stranded by a
// crash has no activation to do it and would answer wrong_state forever. The seed is keyed by interval
// bucket, so running this on every boot, or on several nodes, leaves one cadence. A failed sweep is logged:
// the cadence retries it.
func startConnectionChecks(ctx context.Context, db *store.DB, k *connectionKernel, tid tenant.ID) error {
	sctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	if err := db.WithTenant(sctx, tid, func(ctx context.Context, tx store.Tx) error {
		return k.Jobs.Schedule(ctx, tx, tid)
	}); err != nil {
		return fmt.Errorf("server: schedule connection checks: %w", err)
	}
	if swept, err := k.Service.SweepStranded(sctx, tid, 0); err != nil {
		slog.Warn("server: sweep of stranded connection runs incomplete", "tenant_id", tid.String(), "swept", len(swept), "err", err)
	}
	return nil
}
