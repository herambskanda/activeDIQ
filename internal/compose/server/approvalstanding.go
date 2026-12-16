package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/modules/workflow/approvers"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var errApproverGone = errors.New("server: an approver's account is no longer active")

// approvalStanding serves operation.Standing: the kernel's approver, and for a workflow Request every
// recorded approve decision on the plan, must be an active console account now.
type approvalStanding struct {
	status   approvers.AccountStatus
	deciders func(ctx context.Context, tx store.Tx, tenant, request, operation, planHash string) ([]string, error)
}

// Standing implements operation.Standing.
func (a approvalStanding) Standing(ctx context.Context, tx store.Tx, t tenant.ID, c operation.StandingClaim) error {
	if c.ApprovedBy == "" {
		return errApproverGone
	}
	who := []string{c.ApprovedBy}
	if c.RequestRef != "" {
		decided, err := a.deciders(ctx, tx, t.String(), c.RequestRef, c.Operation, c.PlanHash)
		if err != nil {
			return fmt.Errorf("%w: %w", operation.ErrStandingUnavailable, err)
		}
		if len(decided) == 0 {
			return errors.New("server: the request has no recorded approval of this plan")
		}
		who = append(who, decided...)
	}
	counted, err := approvers.Counted(ctx, a.status, tx, t, who)
	if err != nil {
		return fmt.Errorf("%w: %w", operation.ErrStandingUnavailable, err)
	}
	if len(counted) != len(who) {
		return errApproverGone
	}
	return nil
}
