package operation

// An approval counts only while the approver's console account still exists and is active: the check
// runs at execution time, before a write Step is minted, not only when the approval was given.

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// StandingClaim names the approval a queued write relies on.
type StandingClaim struct {
	Operation  string
	RequestRef string // empty for the kernel's single approval
	PlanHash   string
	ApprovedBy string
}

// Standing says whether every approval behind a claim still counts. nil means it does; any error,
// including a failed lookup, means the write must not happen.
type Standing interface {
	Standing(ctx context.Context, tx store.Tx, t tenant.ID, c StandingClaim) error
}

// RequestDeciders is an optional Gate port for Standing: everyone who recorded an approval of the plan
// on the request that holds the operation.
type RequestDeciders interface {
	ApproveDeciders(ctx context.Context, tx store.Tx, tenant, request, operation, planHash string) ([]string, error)
}

// ErrApprovalLapsed is returned when an approval no longer counts, or cannot be shown to.
var ErrApprovalLapsed = errors.New("operation: the approval no longer stands")

// ReasonApprovalLapsed is the step and attempt reason code of ErrApprovalLapsed.
const ReasonApprovalLapsed = "approval_lapsed"

func claimOf(op opRecord) StandingClaim {
	return StandingClaim{Operation: op.ID, RequestRef: op.RequestRef, PlanHash: op.PlanHash, ApprovedBy: op.ApprovedBy}
}

// checkStanding passes an operation that was never approved. With an approval it fails closed.
func (r *Runner) checkStanding(ctx context.Context, tx store.Tx, t tenant.ID, c StandingClaim) error {
	if c.ApprovedBy == "" {
		return nil
	}
	if r.cfg.Standing == nil {
		return fmt.Errorf("%w: no approver account source", ErrApprovalLapsed)
	}
	if err := r.cfg.Standing.Standing(ctx, tx, t, c); err != nil {
		return fmt.Errorf("%w: %w", ErrApprovalLapsed, err)
	}
	return nil
}
