package operation

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The planning deadline of a directory operation (ADR-0005 amendment M2b-F4K P6). A row in planning is
// born with planning_deadline on the database clock; persisting, failing or chunking the plan clears it,
// and the sweeper fails what is left. An inline plan is cut at Config.PlanTimeout, long before.
const (
	DefaultPlanTimeout  = 4 * time.Minute
	DefaultPlanDeadline = 15 * time.Minute
	// planDeadlineMargin separates the deadline from the longest a live plan can run.
	planDeadlineMargin = 5 * time.Minute
	// planRecordTimeout bounds the steps that record a plan or its failure, which outlive the caller.
	planRecordTimeout = 30 * time.Second
)

// reasonPlanDeadline is the audit reason of a plan failed by its deadline.
const reasonPlanDeadline = "plan_deadline"

// ErrPlanDeadline is the cause of a plan the sweeper failed: nothing persisted it before its deadline.
var ErrPlanDeadline = errors.New("operation: planning deadline passed")

// recordCtx is the context of a step that records a plan or its failure: it survives the caller's
// cancellation and the planning budget, and is bounded on its own.
func recordCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), planRecordTimeout)
}

// clearPlanningDeadline removes the deadline of an operation that is no longer planned inline.
func clearPlanningDeadline(ctx context.Context, tx store.Tx, t tenant.ID, opID string) error {
	if _, err := tx.Exec(ctx, `UPDATE public.operations SET planning_deadline = NULL WHERE tenant_id = $1::uuid AND id = $2::uuid`,
		t.String(), opID); err != nil {
		return fmt.Errorf("operation: clearing the planning deadline: %w", err)
	}
	return nil
}

// directoryOpRow is one new row of the directory path: a submit, or an undo with UndoOf set.
type directoryOpRow struct {
	Tenant             tenant.ID
	ID                 string
	Action             ActionID
	Version            int
	Origin             string
	Actor              authority.Chain
	Input              Input // nil for a secret-input Action: it is never stored in the clear
	MaxObjects         int
	StepUpFresh        bool
	IdempotencyKey     string
	UndoOf             string
	UndoNeededApproval bool
	LinkRef            string // the Request this resubmits; stored once and never changed
	RetryOf            string // the operation whose failed items this plans again; stored once, with LinkRef
	Seed               Pinned
}

// insertDirectoryOp is the one INSERT of a directory operation. It inserts the row and moves it
// draft -> planning in tx, so no committed directory row rests in draft. created is false when the
// requester's idempotency key already names an operation; nothing is written then.
func (r *Runner) insertDirectoryOp(ctx context.Context, tx store.Tx, row directoryOpRow) (created bool, err error) {
	via, _ := json.Marshal(nonNilPrincipals(row.Actor.Via), json.Deterministic(true))
	var input, key, maxObj any
	if row.Input != nil {
		input = []byte(row.Input)
	}
	if row.IdempotencyKey != "" {
		key = row.IdempotencyKey
	}
	if row.MaxObjects > 0 {
		maxObj = row.MaxObjects
	}
	pins, dsas := pinColumns(row.Seed)
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id,
  requester_kind, via, state, plan_valid_until, input, max_objects, step_up_fresh, idempotency_key, hold_reason,
  pins, dsa_guids, pin_exact, undo_of, planning_deadline, link_ref, retry_of)
VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8::jsonb, 'draft', now() + interval '1 hour', $9, $10, $11, $12,
  CASE WHEN $13 THEN 'undo_needed_approval' END, $14::jsonb, $15::jsonb, $16, NULLIF($17, '')::uuid,
  now() + $18 * interval '1 millisecond', NULLIF($19, '')::uuid, NULLIF($20, '')::uuid)
ON CONFLICT (tenant_id, requester_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING
RETURNING id::text`, row.Tenant.String(), row.ID, string(row.Action), row.Version, row.Origin, string(row.Actor.Requester.ID),
		string(row.Actor.Requester.Kind), string(via), input, maxObj, row.StepUpFresh, key, row.UndoNeededApproval,
		pins, dsas, row.Seed.Exact(), row.UndoOf, r.cfg.PlanDeadline.Milliseconds(), row.LinkRef, row.RetryOf).Scan(&id)
	if store.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, insertOpError(err)
	}
	return true, setOperationState(ctx, tx, row.Tenant, row.ID, OpDraft, OpPlanning)
}

// insertOpError maps a refused INSERT of an operation. A second in-flight undo of one operation loses on
// operations_undo_inflight and is already_undone (409), not a server fault.
func insertOpError(err error) error {
	if state, _, constraint := store.SQLConstraint(err); state == "23505" && constraint == "operations_undo_inflight" {
		return &NotUndoableError{Code: UndoAlreadyUndone}
	}
	return fmt.Errorf("operation: creating operation: %w", err)
}
