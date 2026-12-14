package operation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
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
	// KindOperationPlanStuck records that a stale plan could not be failed and needs support, and that
	// support then failed it (reason support_failed_plan).
	KindOperationPlanStuck audit.Kind = "operation.plan_stuck"
	// reasonPlanExpiryStuck is the reason of that event and of its owner alert.
	reasonPlanExpiryStuck = "plan_expiry_stuck"
	// reasonSupportFailedPlan is the reason of the event naming who ran FailStuckPlan.
	reasonSupportFailedPlan = "support_failed_plan"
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
// deadline and not a chunked plan (the re-drive owns those). A row with a plan job still alive is not
// stale either: planJobAlive.
const stalePlanning = `o.state = 'planning' AND o.plan_items IS NULL AND o.planning_deadline < now()`

// planJobAlive reports whether a plan job of the operation is still queued or running.
func planJobAlive(ctx context.Context, tx store.Tx, t tenant.ID, opID string) (bool, error) {
	return jobs.HasLive(ctx, tx, t, JobPlan, "operation", opID)
}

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
		alive, err := planJobAlive(ctx, tx, t, a.Operation)
		if err != nil {
			return nil, err
		}
		if alive {
			continue
		}
		key := planExpireKey(a.Operation, a.Revision)
		// The unique key de-duplicates only live jobs: without this a discarded expiry would be queued
		// again on every sweep.
		discarded, err := jobs.HasDiscarded(ctx, tx, t, JobPlanExpire, key)
		if err != nil {
			return nil, err
		}
		if !discarded {
			if _, err := r.cfg.Jobs.Enqueue(ctx, tx, jobs.Job{Kind: JobPlanExpire, Tenant: t, Args: a, UniqueKey: key}); err != nil {
				return nil, fmt.Errorf("operation: queueing a plan expiry: %w", err)
			}
			continue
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
		err := r.alerted(ctx, t, tx, func(ctx context.Context, q store.Tx, raise raiser) error {
			return r.recordStuckPlan(ctx, q, t, a, raise)
		})
		if err != nil {
			slog.ErrorContext(ctx, "operation: recording a stuck plan failed", "tenant_id", t.String(), "operation_id", a.Operation, "sqlstate", store.SQLState(err))
			errs = append(errs, fmt.Errorf("operation: recording stuck plan %s: %w", a.Operation, err))
		}
	}
	return errors.Join(errs...)
}

// recordStuckPlan writes a row's one operation.plan_stuck event and its owner alert in tx, unless it was
// already recorded.
func (r *Runner) recordStuckPlan(ctx context.Context, tx store.Tx, t tenant.ID, a planExpireArgs, raise raiser) error {
	key := planExpireKey(a.Operation, a.Revision)
	// The event outlives the discarded job, so the alert is raised once even after jobs are cleaned.
	seen, err := audit.Recorded(ctx, tx, t, key)
	if err != nil || seen {
		return err
	}
	op, err := loadOp(ctx, tx, t, a.Operation, false)
	if err != nil {
		return err
	}
	if op.State != OpPlanning || op.Revision != a.Revision {
		return nil // moved on since the shared sweep transaction read it
	}
	if err := r.emit(ctx, tx, audit.Event{ID: key, Kind: KindOperationPlanStuck, Actor: op.Chain,
		Key: step.Key{Operation: step.OperationID(op.ID)}, Outcome: audit.Failure, Reason: reasonPlanExpiryStuck,
		Details: alertDetails(SeverityHigh, reasonPlanExpiryStuck)}); err != nil {
		return err
	}
	return raise(ctx, tx, Alert{Key: key, Severity: SeverityHigh, Reason: reasonPlanExpiryStuck, Operation: op.ID,
		Principal: op.Chain.Requester.ID, Initiator: op.Chain})
}

// lockStalePlan locks operation id when it is a stale plan (of that revision, unless revision is 0).
func lockStalePlan(ctx context.Context, tx store.Tx, t tenant.ID, id string, revision int) (bool, error) {
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM public.operations o WHERE o.tenant_id = $1::uuid AND o.id = $2::uuid AND ($3 = 0 OR o.plan_revision = $3)
AND `+stalePlanning+` FOR UPDATE`, t.String(), id, revision).Scan(&one)
	if store.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("operation: locking a stale plan: %w", err)
	}
	// Read after the row lock, so the answer is no older than the lock.
	alive, err := planJobAlive(ctx, tx, t, id)
	return err == nil && !alive, err
}

// expirePlan is the body of operation.planexpire: it fails the operation as plan_failed if the row is
// still the stale plan of that revision, and does nothing otherwise.
func (r *Runner) expirePlan(ctx context.Context, t tenant.ID, tx txFunc, a planExpireArgs) error {
	return tx(ctx, func(ctx context.Context, q store.Tx) error {
		stale, err := lockStalePlan(ctx, q, t, a.Operation, a.Revision)
		if err != nil || !stale {
			return err // not stale: persisted, cancelled or re-planned meanwhile
		}
		op, err := loadOp(ctx, q, t, a.Operation, false)
		if err != nil {
			return err
		}
		return r.failPlanIn(ctx, q, t, op, ErrPlanDeadline)
	})
}

// FailStuckPlan is the support exit for a stale plan the sweep could not fail (operation.plan_stuck): it
// fails it as plan_failed, which releases its undo slot, and records support as the actor of that act. It
// is ErrConflict when the operation is not a stale plan. It checks no permission: only a host-side
// operator tool may call it, never an API route. An error leaves the row as it was.
func (r *Runner) FailStuckPlan(ctx context.Context, t tenant.ID, support authority.Chain, opID string) error {
	if support.Requester.ID == "" || support.Requester.Kind != authority.Human {
		return fmt.Errorf("%w: a stuck plan is failed by a named person", ErrInvalid)
	}
	return r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		stale, err := lockStalePlan(ctx, tx, t, opID, 0)
		if err != nil {
			return err
		}
		if !stale {
			return fmt.Errorf("%w: not a stale plan", ErrConflict)
		}
		op, err := loadOp(ctx, tx, t, opID, false)
		if err != nil {
			return err
		}
		if err := r.failPlanIn(ctx, tx, t, op, ErrPlanDeadline); err != nil {
			return err
		}
		return r.emit(ctx, tx, audit.Event{ID: "op-" + op.ID + "-support-failed-plan", Kind: KindOperationPlanStuck, Actor: support,
			Key: step.Key{Operation: step.OperationID(op.ID)}, Outcome: audit.Success, Reason: reasonSupportFailedPlan})
	})
}
