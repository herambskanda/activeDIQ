package operation

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// PlanHeader is what a reader of a recorded plan shows about the operation as a whole.
type PlanHeader struct {
	Items      int
	ValidUntil *time.Time // nil: the plan does not lapse
}

// PlanRow is one recorded item of a plan. Steps is empty for an item the plan skipped or blocked.
type PlanRow struct {
	Item   int
	State  ItemState
	Reason string
	Target authority.TargetRef
	Steps  []StepPlan
}

// PlanHeaders reads the headers of the named operations in the caller's tenant transaction. An id with no
// operation is absent from the answer. The caller decides who may see them: this is a read for a module
// that already authorised the viewer against its own record of the operation.
func PlanHeaders(ctx context.Context, tx store.Tx, t tenant.ID, opIDs []string) (map[string]PlanHeader, error) {
	out := make(map[string]PlanHeader, len(opIDs))
	if len(opIDs) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT o.id::text, o.plan_valid_until,
  (SELECT count(*) FROM public.operation_items i WHERE i.tenant_id = o.tenant_id AND i.operation_id = o.id)
FROM public.operations o WHERE o.tenant_id = $1::uuid AND o.id = ANY($2::uuid[])`, t.String(), opIDs)
	if err != nil {
		return nil, fmt.Errorf("operation: reading plan headers: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var h PlanHeader
		if err := rows.Scan(&id, &h.ValidUntil, &h.Items); err != nil {
			return nil, fmt.Errorf("operation: reading plan headers: %w", err)
		}
		out[id] = h
	}
	return out, rows.Err()
}

// WalkPlan calls visit for each recorded item after item number after (-1 for all), in item order, until
// visit returns false. Rows are read as they are visited, so a long plan is never held whole.
func WalkPlan(ctx context.Context, tx store.Tx, t tenant.ID, opID string, after int, visit func(PlanRow) bool) error {
	rows, err := tx.Query(ctx, `SELECT i.item_no, i.state, COALESCE(i.reason, ''), i.target, s.plan
FROM public.operation_items i
LEFT JOIN public.operation_steps s ON s.tenant_id = i.tenant_id AND s.operation_id = i.operation_id AND s.item_no = i.item_no
WHERE i.tenant_id = $1::uuid AND i.operation_id = $2::uuid AND i.item_no > $3
ORDER BY i.item_no, s.step_no`, t.String(), opID, after)
	if err != nil {
		return fmt.Errorf("operation: reading plan rows: %w", err)
	}
	defer rows.Close()
	var cur PlanRow
	have := false
	for rows.Next() {
		var item int
		var state, reason string
		var target, plan []byte
		if err := rows.Scan(&item, &state, &reason, &target, &plan); err != nil {
			return fmt.Errorf("operation: reading plan rows: %w", err)
		}
		if !have || item != cur.Item {
			if have && !visit(cur) {
				return nil
			}
			cur, have = PlanRow{Item: item, State: ItemState(state), Reason: reason}, true
			if err := json.Unmarshal(target, &cur.Target); err != nil {
				return fmt.Errorf("operation: corrupt plan target: %w", err)
			}
		}
		if plan != nil {
			var sp StepPlan
			if err := json.Unmarshal(plan, &sp); err != nil {
				return fmt.Errorf("operation: corrupt plan: %w", err)
			}
			cur.Steps = append(cur.Steps, sp)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("operation: reading plan rows: %w", err)
	}
	if have {
		visit(cur)
	}
	return nil
}
