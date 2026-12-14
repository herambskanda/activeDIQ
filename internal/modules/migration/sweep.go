package migration

import (
	"context"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	// SweepKind is the periodic job that ends the jobs past their TTL.
	SweepKind = "migration.quarantine.sweep"
	// sweepEvery bounds how long an expired job keeps its row active and its object on disk. Nothing can
	// read it meanwhile: OpenQuarantine refuses from the expiry instant.
	sweepEvery = 5 * time.Minute
)

// expireJob ends one expired job: the state, the destroyed key and the audit event commit in one
// transaction, so none of the three exists without the others. It writes nothing else. It is the system
// writer of ADR-0005 rule 10 for migration_jobs (o3-writers.json).
func (s *Service) expireJob(ctx context.Context, t tenant.ID, jobID string, now time.Time) error {
	return s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		j, found, err := getJob(ctx, tx, jobID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNoSuchJob
		}
		tag, err := tx.Exec(ctx, cancelJobSQL, jobID)
		if err != nil {
			return fmt.Errorf("migration: expire job: %w", err)
		}
		if tag.RowsAffected() != 1 {
			return ErrJobNotActive
		}
		if err := shredJobKey(ctx, tx, t.String(), jobID, AbortReasonTTL, now); err != nil {
			return err
		}
		return s.Audit.Append(ctx, tx, audit.Event{
			ID: SweepKind + ":" + jobID, Kind: AuditJobAborted, At: now, Actor: ttlSweeper,
			Target: authority.TargetRef{GUID: jobID, Class: TargetClassJob}, Component: string(ModuleID), Outcome: audit.Success, Reason: AbortReasonTTL,
			Changes: []audit.Change{
				{Attribute: "state", Before: []string{j.State}, After: []string{"cancelled"}},
				{Attribute: "reason", After: []string{AbortReasonTTL}},
			},
		})
	})
}

// sweepKind is the job: it schedules its successor first, so a sweep that fails does not end the cadence.
func (s *Service) sweepKind(reg *jobs.Registry) jobs.Kind {
	return jobs.Kind{
		Name: SweepKind, Timeout: sweepEvery, Mode: jobs.ModeManagedTx,
		RunManaged: func(ctx context.Context, jt jobs.TenantTx, c jobs.Claimed) error {
			if err := jt.Run(ctx, func(ctx context.Context, tx store.Tx) error {
				return s.scheduleSweep(ctx, reg, tx, c.Tenant)
			}); err != nil {
				return err
			}
			_, err := s.abortExpired(ctx, c.Tenant)
			return err
		},
	}
}

// scheduleSweep enqueues the tenant's next sweep, keyed by its time slot: seeding on every boot, or on
// several nodes, leaves one cadence.
func (s *Service) scheduleSweep(ctx context.Context, reg *jobs.Registry, tx store.Tx, tid tenant.ID) error {
	at := s.now().UTC().Truncate(sweepEvery).Add(sweepEvery)
	_, err := reg.Enqueue(ctx, tx, jobs.Job{Kind: SweepKind, Tenant: tid, Args: struct{}{},
		UniqueKey: "slot:" + at.Format("200601021504"), RunAt: at})
	return err
}
