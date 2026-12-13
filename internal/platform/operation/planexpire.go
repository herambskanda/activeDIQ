package operation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Sweeper step of the planning deadline (ADR-0005 amendment M2b-F4K P6). The sweeper fails nothing
// in its shared transaction, so one bad row cannot roll back the other steps. It queues one
// operation.planexpire job per stale row; a row whose job was discarded is alerted once, in its own
// transaction after the shared one, and left.

const (
	// JobPlanExpire fails one operation whose planning deadline passed.
	JobPlanExpire = "operation.planexpire"
	// KindOperationPlanStuck records that a stale plan could not be failed and needs support.
	KindOperationPlanStuck audit.Kind = "operation.plan_stuck"
	// reasonPlanExpiryStuck is the reason of that event and of its owner alert.
	reasonPlanExpiryStuck = "plan_expiry_stuck"
)

type planExpireArgs struct {
	Operation string `json:"operation"`
	Revision  int    `json:"revision"`
}

// planExpireKey is the unique key of a row's expiry job and the ID of its one stuck event.
func planExpireKey(opID string, revision int) string {
	return fmt.Sprintf("planexpire:%s:%d", opID, revision)
}

// stalePlanning is the predicate, over operations o, of an inline plan nobody will persist: past its
// deadline, not a chunked plan (the re-drive owns those) and with no plan job still alive.
const stalePlanning = `o.state = 'planning' AND o.plan_items IS NULL AND o.planning_deadline < now()
AND NOT EXISTS (SELECT 1 FROM public.jobs j WHERE j.tenant_id = o.tenant_id AND j.kind = 'operation.plan'
  AND j.state IN ('available', 'running') AND j.args->>'operation' = o.id::text)`

// sweepStalePlanning queues the expiry of every stale row in tx. It returns the rows whose expiry job was
// discarded: reportStuckPlans handles those once tx has committed.
func (r *Runner) sweepStalePlanning(ctx context.Context, tx store.Tx, t tenant.ID) ([]planExpireArgs, error) {
	if r.cfg.Jobs == nil {
		return nil, nil
	}
	rows, err := tx.Query(ctx, `SELECT o.id::text, o.plan_revision FROM public.operations o WHERE o.tenant_id = $1::uuid AND `+stalePlanning, t.String())
	if err != nil {
		return nil, fmt.Errorf("operation: reading stale plans: %w", err)
	}
	var list []planExpireArgs
	for rows.Next() {
		var a planExpireArgs
		if err := rows.Scan(&a.Operation, &a.Revision); err != nil {
			rows.Close()
			return nil, err
		}
		list = append(list, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var stuck []planExpireArgs
	for _, a := range list {
		key := planExpireKey(a.Operation, a.Revision)
		// The unique key de-duplicates only live jobs: without this a discarded expiry would be queued
		// again on every sweep.
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM public.jobs WHERE tenant_id = $1::uuid AND kind = $2 AND unique_key = $3 AND state = 'discarded' LIMIT 1`,
			t.String(), JobPlanExpire, key).Scan(&one)
		if store.IsNoRows(err) {
			if _, err := r.cfg.Jobs.Enqueue(ctx, tx, jobs.Job{Kind: JobPlanExpire, Tenant: t, Args: a, UniqueKey: key}); err != nil {
				return nil, fmt.Errorf("operation: queueing a plan expiry: %w", err)
			}
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("operation: reading discarded plan expiries: %w", err)
		}
		stuck = append(stuck, a)
	}
	return stuck, nil
}

// reportStuckPlans records and alerts each row whose expiry was discarded, in one transaction per row:
// what made the job fail (a row that does not decode, a refused event) can fail here too, and must cost
// only that row. A row that fails is logged, returned in the joined error and tried again next sweep.
func (r *Runner) reportStuckPlans(ctx context.Context, t tenant.ID, tx txFunc, stuck []planExpireArgs) error {
	var errs []error
	for _, a := range stuck {
		var alert *Alert
		err := tx(ctx, func(ctx context.Context, q store.Tx) (err error) {
			alert, err = r.recordStuckPlan(ctx, q, t, a)
			return err
		})
		if err != nil {
			slog.ErrorContext(ctx, "operation: recording a stuck plan failed", "tenant_id", t.String(), "operation_id", a.Operation, "sqlstate", store.SQLState(err))
			errs = append(errs, fmt.Errorf("operation: recording stuck plan %s: %w", a.Operation, err))
			continue
		}
		if alert != nil {
			r.alert(ctx, *alert)
		}
	}
	return errors.Join(errs...)
}

// recordStuckPlan writes a row's one operation.plan_stuck event and returns its owner alert, or nil when
// it was already recorded.
func (r *Runner) recordStuckPlan(ctx context.Context, tx store.Tx, t tenant.ID, a planExpireArgs) (*Alert, error) {
	key := planExpireKey(a.Operation, a.Revision)
	// The event outlives the discarded job, so the alert is raised once even after jobs are cleaned.
	seen, err := audit.Recorded(ctx, tx, t, key)
	if err != nil || seen {
		return nil, err
	}
	op, err := loadOp(ctx, tx, t, a.Operation, false)
	if err != nil {
		return nil, err
	}
	if op.State != OpPlanning || op.Revision != a.Revision {
		return nil, nil // moved on since the shared sweep transaction read it
	}
	if err := r.emit(ctx, tx, audit.Event{ID: key, Kind: KindOperationPlanStuck, Actor: op.Chain,
		Key: step.Key{Operation: step.OperationID(op.ID)}, Outcome: audit.Failure, Reason: reasonPlanExpiryStuck}); err != nil {
		return nil, err
	}
	return &Alert{Severity: "high", Reason: reasonPlanExpiryStuck, Operation: op.ID, Tenant: t,
		Principal: op.Chain.Requester.ID, Initiator: op.Chain}, nil
}

// expirePlan is the body of operation.planexpire: it fails the operation as plan_failed if the row is
// still the stale plan of that revision, and does nothing otherwise.
func (r *Runner) expirePlan(ctx context.Context, t tenant.ID, tx txFunc, a planExpireArgs) error {
	return tx(ctx, func(ctx context.Context, q store.Tx) error {
		var one int
		err := q.QueryRow(ctx, `SELECT 1 FROM public.operations o WHERE o.tenant_id = $1::uuid AND o.id = $2::uuid AND o.plan_revision = $3
AND `+stalePlanning+` FOR UPDATE`, t.String(), a.Operation, a.Revision).Scan(&one)
		if store.IsNoRows(err) {
			return nil // persisted, cancelled or re-planned meanwhile
		}
		if err != nil {
			return fmt.Errorf("operation: locking a stale plan: %w", err)
		}
		op, err := loadOp(ctx, q, t, a.Operation, false)
		if err != nil {
			return err
		}
		return r.failPlanIn(ctx, q, t, op, ErrPlanDeadline)
	})
}
