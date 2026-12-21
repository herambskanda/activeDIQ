package store

// The system writes of a re-plan hold (K2, K6). They take no viewer: the gate calls them inside the
// kernel's hold transaction.

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
)

// OperationRequest is what a re-plan needs of the Request an operation already has.
type OperationRequest struct {
	ID                string
	RequesterID       string
	DefinitionID      string
	DefinitionVersion int
}

// ForOperation returns the Request of an operation; found is false when it has none.
func ForOperation(ctx context.Context, tx dbstore.Tx, tenant, operation string) (r OperationRequest, found bool, err error) {
	const q = `SELECT id::text, requester_id, definition_id, definition_version FROM public.workflow_requests
  WHERE tenant_id = $1::uuid AND operation_id = $2::uuid`
	if err := tx.QueryRow(ctx, q, tenant, operation).Scan(&r.ID, &r.RequesterID, &r.DefinitionID, &r.DefinitionVersion); err != nil {
		if dbstore.IsNoRows(err) {
			return OperationRequest{}, false, nil
		}
		return OperationRequest{}, false, fmt.Errorf("workflow store: read request of operation: %w", err)
	}
	return r, true, nil
}

// Held is the position a re-held Request goes back to.
type Held struct {
	ID        string
	To        requests.State
	Stage     int
	PlanHash  string
	Assignees []string
	Reasons   []byte
}

// Rehold takes an open Request that is not executing back to h. It is deliberately not MoveTo: a new
// plan voids the progress made, which the decision edges of the state machine do not express. An ended
// or executing Request is ErrConflict.
func Rehold(ctx context.Context, tx dbstore.Tx, tenant string, h Held) error {
	on, err := shareSwitch(ctx, tx, tenant)
	if err != nil {
		return err
	}
	if !on {
		return ErrDisabled
	}
	const upd = `UPDATE public.workflow_requests SET
  former_assignees = ARRAY(SELECT DISTINCT p FROM unnest(former_assignees || current_assignees) p WHERE p <> ALL($6::text[])),
  current_assignees = $6::text[], assignee_reasons = $7::jsonb, state = $3, stage = $4, plan_hash = NULLIF($5, ''),
  version = version + 1, updated_at = now()
  WHERE tenant_id = $1::uuid AND id = $2::uuid AND state = ANY($8::text[]) AND state <> 'executing'`
	tag, err := tx.Exec(ctx, upd, tenant, h.ID, string(h.To), h.Stage, h.PlanHash, h.Assignees, string(h.Reasons), openStateStrings())
	if err != nil {
		return fmt.Errorf("workflow store: rehold: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// Spend moves the Request of an operation to a plan revision: decisions recorded at an earlier one stop
// counting. They stay on the timeline.
func Spend(ctx context.Context, tx dbstore.Tx, tenant, operation, id string, revision int) error {
	const upd = `UPDATE public.workflow_requests SET plan_revision = $4, updated_at = now()
  WHERE tenant_id = $1::uuid AND id = $2::uuid AND operation_id = $3::uuid AND plan_revision <= $4`
	tag, err := tx.Exec(ctx, upd, tenant, id, operation, revision)
	if err != nil {
		return fmt.Errorf("workflow store: spend decisions: %w", err)
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}
