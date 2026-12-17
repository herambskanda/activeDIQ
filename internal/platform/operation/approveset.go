package operation

// The decision set of a workflow Request (ADR-0005 amendment M2d-F1, K4). ApproveRequest hands the
// kernel every decision of the Request's final stage, and the kernel checks each one itself.

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// BasisProvider is the optional half of a Gate that can name an approver basis for one of its own
// Requests. A nil basis, like a gate without this half, leaves the kernel's own scope rule in force.
// An error refuses the approval.
type BasisProvider interface {
	Basis(ctx context.Context, t tenant.ID, requestRef string) (ApproverBasis, error)
}

// releasing is the decision that releases the hold: the last of the set.
func releasing(decisions []BasisDecision) Approval {
	return decisions[len(decisions)-1].Approval
}

// authoriseRelease decides whether an approval may release op. A nil decision set is the kernel's
// single approval: the approver rules and operation.approve over every item. With a set, every
// decision passes the approver rules, names this plan, and together they cover every item. Then, for a
// gate hold with a basis, the basis authorises each decision. In every other case (a kernel hold, or no
// basis) the releasing principal needs operation.approve over every item.
func (r *Runner) authoriseRelease(ctx context.Context, op opRecord, needStepUp bool, targets []authority.TargetRef,
	ap Approval, decisions []BasisDecision) error {
	if decisions == nil {
		if err := r.checkApprover(ctx, op, ap, needStepUp); err != nil {
			return err
		}
		return r.requireApproverScope(ctx, op, targets, ap.Principal)
	}
	for _, d := range decisions {
		if err := r.checkApprover(ctx, op, d.Approval, needStepUp); err != nil {
			return err
		}
	}
	keys, err := r.loadCoverageKeys(ctx, op.Tenant, op.ID)
	if err != nil {
		return err
	}
	if op.Hold == HoldGate {
		if p, ok := r.cfg.Gate.(BasisProvider); ok {
			basis, err := p.Basis(ctx, op.Tenant, op.RequestRef)
			if err != nil {
				return fmt.Errorf("%w: approver basis: %w", ErrNotApprover, err)
			}
			if basis != nil {
				return checkBasisDecisions(ctx, op.Hold, op.PlanHash, basis, decisions, keys)
			}
		}
	}
	if err := checkCoverage(op.PlanHash, decisions, keys, nil); err != nil {
		return err
	}
	return r.requireApproverScope(ctx, op, targets, ap.Principal)
}

// loadCoverageKeys returns the coverage key of every item of the persisted plan, blocked items
// included (amendment M2c-F0 A5: the item's Subject when it has one, else its target GUID).
func (r *Runner) loadCoverageKeys(ctx context.Context, t tenant.ID, opID string) ([]string, error) {
	items := storedItems{db: r.cfg.DB, t: t, op: opID}
	var out []string
	for after := -1; ; {
		page, err := items.Page(ctx, after, coveragePage)
		if err != nil {
			return nil, fmt.Errorf("operation: loading coverage keys: %w", err)
		}
		for _, it := range page {
			if it.Key == "" {
				return nil, fmt.Errorf("%w: item %d has no coverage key", ErrBasisCoverage, it.Item)
			}
			out = append(out, it.Key)
			after = it.Item
		}
		if len(page) < coveragePage {
			return out, nil
		}
	}
}

const coveragePage = 1000

// outgrewBasis reports that a re-plan of a gate-held operation now meets a kernel hold. An approval
// given on the gate's basis does not cover it, so the operation is held again even with an unchanged
// plan hash.
func outgrewBasis(was, now HoldReason) bool {
	return was == HoldGate && now != HoldNone && now != HoldITSMOrigin && now != HoldLinkedRequest
}
