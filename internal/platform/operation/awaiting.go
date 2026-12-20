package operation

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// AwaitingOperation is one operation waiting for the kernel's single approval.
type AwaitingOperation struct {
	Operation string
	Action    ActionID
	Origin    string
	Hold      HoldReason
	PlanHash  string
}

// ListAwaiting pages the operations held for kernel single approval, those no workflow Request claimed
// (ADR-0005 amendment M2d-F1, K8), in ID order after the given ID ("" starts). It does not authorise:
// the caller shows a row only to someone who may see that operation.
func (r *Runner) ListAwaiting(ctx context.Context, t tenant.ID, after string, limit int) ([]AwaitingOperation, error) {
	if t.IsZero() || limit < 1 || limit > 200 || (after != "" && !uuidText.MatchString(after)) {
		return nil, fmt.Errorf("%w: listing needs a tenant, a limit from 1 to 200 and a UUID cursor", ErrInvalid)
	}
	var out []AwaitingOperation
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, `SELECT id::text, action_id, origin, COALESCE(hold_reason, ''), COALESCE(plan_hash, '')
FROM public.operations WHERE tenant_id = $1::uuid AND state = $2 AND request_ref IS NULL
AND (NULLIF($3, '') IS NULL OR id > NULLIF($3, '')::uuid) ORDER BY id LIMIT $4`, t.String(), string(OpAwaitingApproval), after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a AwaitingOperation
			if err := rows.Scan(&a.Operation, &a.Action, &a.Origin, &a.Hold, &a.PlanHash); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("operation: listing awaiting operations: %w", err)
	}
	return out, nil
}
