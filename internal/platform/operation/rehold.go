package operation

// A re-plan of a held operation must not loosen its hold (ADR-0005 rule 8).

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ErrStandingUnavailable is wrapped by a Standing whose lookup failed, as opposed to one that found the
// approval gone. Nothing is written and nothing is recorded as lapsed; the work is tried again.
var ErrStandingUnavailable = errors.New("operation: the approver's standing could not be read")

// SpentObserver is the optional half of a HoldObserver that is told which decisions no longer count.
// OnSpent follows OnHeld in the same transaction: every decision recorded for ref before this plan
// revision is spent, even when the plan hash is unchanged. It is also called on the first hold.
type SpentObserver interface {
	OnSpent(ctx context.Context, tx store.Tx, t tenant.ID, opID, ref string, revision int) error
}

func (r *Runner) onSpent(ctx context.Context, tx store.Tx, t tenant.ID, opID, ref string, revision int) error {
	obs, ok := r.cfg.Gate.(SpentObserver)
	if !ok || ref == "" {
		return nil
	}
	if err := obs.OnSpent(ctx, tx, t, opID, ref, revision); err != nil {
		return fmt.Errorf("operation: spending earlier decisions: %w", err)
	}
	return nil
}

// keepHeld turns a gate's Allow back into a hold when the operation was held by the gate, or claimed by
// a Request, and has no approval of the plan it now has. The gate learns the new plan through OnHeld.
func keepHeld(op opRecord, route Route, approved bool) Route {
	if route.Kind == RouteAllow && !approved && (op.Hold == HoldGate || op.RequestRef != "") {
		return Route{Kind: RouteHold, Ref: op.RequestRef}
	}
	return route
}

// reholdReason is recordedHold, except that a hold already recorded under a kernel reason keeps it when
// no kernel rule matches any more: only the kernel's own approver rule may release it.
func reholdReason(was, kernel HoldReason, route Route) HoldReason {
	if kernel == HoldNone && was != HoldNone {
		return was
	}
	return recordedHold(kernel, route)
}
