package operation

// OnHeld (ADR-0005 amendment M2d-F1, K2): a gate that claimed a hold records its Request in the
// transaction that holds the operation, so neither exists without the other.

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// HeldOperation is the operation a gate's Request is for.
type HeldOperation struct {
	Tenant    tenant.ID
	Operation string
	Action    ActionID
	PlanHash  string
	Hold      HoldReason
	Origin    string
	Chain     authority.Chain
	// LinkRef is the Request this operation resubmits, or empty.
	LinkRef string
	// RetryOf is the operation whose failed items this plans again, or empty (set with LinkRef).
	RetryOf string
	// Items is the number of items in the plan held.
	Items int
}

// HoldObserver is the optional half of a Gate that keeps Requests. OnHeld is called in the hold
// transaction with the Ref its Route returned; an error rolls the hold back. It is also how the gate
// learns a new plan hash (K6): a plan that lapsed before queueing is planned again, and a changed plan
// is held again, so OnHeld is called once more for the same Ref with the new PlanHash. The observer
// must then treat the decisions made on the old hash as spent. A plan that came out unchanged keeps
// its approval and is queued without a second call.
type HoldObserver interface {
	OnHeld(ctx context.Context, tx store.Tx, op HeldOperation, ref string) error
}

func (r *Runner) onHeld(ctx context.Context, tx store.Tx, op HeldOperation, ref string) error {
	obs, ok := r.cfg.Gate.(HoldObserver)
	if !ok || ref == "" {
		return nil // no Request: the hold is the kernel's single approval
	}
	if err := obs.OnHeld(ctx, tx, op, ref); err != nil {
		return fmt.Errorf("operation: recording the held request: %w", err)
	}
	return nil
}

// BindGate sets the approval gate the booted modules registered (EP-4). The runner is built before the
// modules boot; call this once, before serving. nil keeps the default.
func (r *Runner) BindGate(g Gate) {
	if g != nil {
		r.cfg.Gate = g
	}
}

// recordedHold is the reason an operation is held under, the same on first plan and re-plan. A gate
// that claims a hold the kernel only raised for its ITSM origin or a resubmission owns it (K8); every other kernel
// reason keeps its own name.
func recordedHold(kernel HoldReason, route Route) HoldReason {
	if route.Kind == RouteHold && (kernel == HoldNone || kernel == HoldITSMOrigin || kernel == HoldLinkedRequest) {
		return HoldGate
	}
	return kernel
}
