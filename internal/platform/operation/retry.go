package operation

import (
	"context"
	"encoding/json/v2"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// CanRetry reports, as nil, that the actor may retry the failed items of the operation srcOp (partially
// succeeded or failed); otherwise the refusal RetryDirectory would give. It plans nothing.
func (r *Runner) CanRetry(ctx context.Context, t tenant.ID, actor authority.Chain, srcOp string) error {
	_, err := r.linkedSource(ctx, t, actor, srcOp, OpPartiallySucceeded, OpFailed)
	return err
}

// RetryDirectory plans the failed items of the operation srcOp again, as a new operation linked to the
// workflow Request linkRef. It is ResubmitDirectory with one more rule: every plan and re-plan of the new
// operation keeps only the steps of the items that failed in srcOp (retryFilter), so what was done is not
// done twice. The hold, the gate, the requester check, the idempotency and admit semantics are the same.
func (r *Runner) RetryDirectory(ctx context.Context, t tenant.ID, actor authority.Chain, srcOp, linkRef, clientKey string, freshStepUp bool, admit func(context.Context) error) (Submission, error) {
	if linkRef == "" || srcOp == "" {
		return Submission{}, fmt.Errorf("%w: a retry needs its source request and operation", ErrInvalid)
	}
	return r.submitLinked(ctx, t, actor, "retry", srcOp, srcOp, linkRef, clientKey, freshStepUp, admit)
}

// coverageKey is what ties a step to the item it belongs to across two plans: the Subject of a composite
// step, else the GUID of its target.
func coverageKey(sp StepPlan) string {
	if !sp.Subject.IsZero() {
		return "composite/" + sp.Subject.String()
	}
	return "target/" + sp.Target.GUID
}

// retryFilter keeps, from a fresh plan of a retry, only the steps whose coverage key belongs to an item of
// op.RetryOf that failed. The plan has read live state, so what is kept is the current diff. It fails
// the plan when a failed key is missing from the plan (the item cannot be retried as it was) or is shared
// with an item that did not fail (a retry would repeat finished work); it never returns a partial answer.
func (r *Runner) retryFilter(ctx context.Context, t tenant.ID, op opRecord, steps []StepPlan) ([]StepPlan, error) {
	failed, other := map[string]bool{}, map[string]bool{}
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT i.state, s.plan FROM public.operation_items i
JOIN public.operation_steps s ON s.tenant_id = i.tenant_id AND s.operation_id = i.operation_id AND s.item_no = i.item_no
WHERE i.tenant_id = $1::uuid AND i.operation_id = $2::uuid`, t.String(), op.RetryOf)
		if err != nil {
			return fmt.Errorf("operation: reading the items to retry: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var state string
			var plan []byte
			if err := rows.Scan(&state, &plan); err != nil {
				return err
			}
			var sp StepPlan
			if err := json.Unmarshal(plan, &sp); err != nil {
				return fmt.Errorf("operation: corrupt plan: %w", err)
			}
			if ItemState(state) == ItemFailed {
				failed[coverageKey(sp)] = true
			} else {
				other[coverageKey(sp)] = true
			}
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	if len(failed) == 0 {
		return nil, fmt.Errorf("%w: the operation to retry has no failed item", ErrInvalid)
	}
	kept := make([]StepPlan, 0, len(steps))
	seen := map[string]bool{}
	for _, sp := range steps {
		if k := coverageKey(sp); failed[k] {
			kept, seen[k] = append(kept, sp), true
		}
	}
	for k := range failed {
		if !seen[k] || other[k] {
			return nil, fmt.Errorf("%w: a failed item cannot be told apart in the new plan", ErrInvalid)
		}
	}
	return kept, nil
}
