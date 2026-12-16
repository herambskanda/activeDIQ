package operation

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// DeciderKind is what a decider is about to do.
type DeciderKind string

// Decider kinds. Only an approval can need a fresh step-up.
const (
	DeciderReview   DeciderKind = "review"
	DeciderApproval DeciderKind = "approval"
	DeciderReject   DeciderKind = "reject"
)

// CheckDecider runs the kernel's approver rules for one decider of a workflow stage, without recording
// anything, alerts included (ADR-0005 amendment M2d-F1, K3). It is checkApprover, the function Approve
// and ApproveRequest call. It says nothing about scope or coverage.
func (r *Runner) CheckDecider(ctx context.Context, t tenant.ID, opID string, ap Approval, kind DeciderKind) error {
	if kind != DeciderReview && kind != DeciderApproval && kind != DeciderReject {
		return fmt.Errorf("%w: unknown decider kind %q", ErrInvalid, kind)
	}
	if !uuidText.MatchString(opID) || t.IsZero() {
		return fmt.Errorf("%w: a decision needs a tenant and an operation UUID", ErrInvalid)
	}
	var op opRecord
	var sum stepSummary
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		if op, err = loadOp(ctx, tx, t, opID, false); err != nil {
			return err
		}
		sum, err = summariseSteps(ctx, tx, t, opID)
		return err
	})
	if err != nil {
		return err
	}
	needStepUp := false
	if kind != DeciderReject {
		if err := refuseUnclaimedITSM(op); err != nil {
			return err
		}
	}
	if kind == DeciderApproval {
		act, ok := r.cfg.Registry.Lookup(op.Action)
		if !ok {
			return fmt.Errorf("%w: %q", ErrUnknown, op.Action)
		}
		needStepUp = act.Describe().NeedsStepUp(Input(op.Input)) || sum.Worst == Irreversible
	}
	quiet := *r
	quiet.cfg.Alerts = nil
	return quiet.checkApprover(ctx, op, ap, needStepUp)
}
