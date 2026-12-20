package operation

// The paged view of a whole plan that a gate reads (ADR-0005 amendment M2d-F1, K1). PlanSummary.PlanHash
// is the digest of the full plan; Items is its count.

import (
	"context"
	"encoding/json/v2"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// PlanItem is one item of a plan. Key is its coverage key: the step's Subject when it has one, else
// the target GUID (amendment M2c-F0 A5).
type PlanItem struct {
	Item   int
	Key    string
	Target authority.TargetRef
}

// PlanItems pages every item of a plan in item order. Page returns at most limit items numbered above
// after (-1 starts); an empty page ends the plan.
type PlanItems interface {
	Page(ctx context.Context, after, limit int) ([]PlanItem, error)
}

func coveredItem(n int, target authority.TargetRef, sp StepPlan) PlanItem {
	key := sp.Subject.String()
	if key == "" {
		key = target.GUID
	}
	return PlanItem{Item: n, Key: key, Target: target}
}

// plannedItems serves a plan that is still in memory: one item per step.
type plannedItems []StepPlan

func (p plannedItems) Page(_ context.Context, after, limit int) ([]PlanItem, error) {
	var out []PlanItem
	for i := max(after+1, 0); i < len(p) && len(out) < limit; i++ {
		out = append(out, coveredItem(i, p[i].Target, p[i]))
	}
	return out, nil
}

// storedItems serves a persisted plan. Blocked items have no step and are covered by their target.
type storedItems struct {
	db TxRunner
	t  tenant.ID
	op string
}

func (s storedItems) Page(ctx context.Context, after, limit int) ([]PlanItem, error) {
	var out []PlanItem
	err := s.db.WithTenant(ctx, s.t, func(ctx context.Context, tx store.Tx) error {
		out = out[:0]
		rows, err := tx.Query(ctx, `SELECT i.item_no, i.target, s.plan FROM public.operation_items i
LEFT JOIN public.operation_steps s ON s.tenant_id = i.tenant_id AND s.operation_id = i.operation_id AND s.item_no = i.item_no AND s.step_no = 0
WHERE i.tenant_id = $1::uuid AND i.operation_id = $2::uuid AND i.item_no > $3 ORDER BY i.item_no LIMIT $4`, s.t.String(), s.op, after, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n int
			var target, plan []byte
			if err := rows.Scan(&n, &target, &plan); err != nil {
				return err
			}
			var tr authority.TargetRef
			var sp StepPlan
			if err := json.Unmarshal(target, &tr); err != nil {
				return err
			}
			if plan != nil {
				if err := json.Unmarshal(plan, &sp); err != nil {
					return err
				}
			}
			out = append(out, coveredItem(n, tr, sp))
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("operation: paging plan items: %w", err)
	}
	return out, nil
}
