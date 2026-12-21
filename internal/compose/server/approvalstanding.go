package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var errApproverGone = errors.New("server: an approver's account is no longer active")

// approvalStanding serves operation.Standing: the kernel's approver, and for a workflow Request every
// recorded approve decision on the plan, must be an active console account now.
type approvalStanding struct {
	status rbac.OwnerStatus
	// deciders is bound with the gate after the modules boot; until then a request's approval cannot be
	// shown to stand.
	deciders func(ctx context.Context, tx store.Tx, tenant, request, operation, planHash string) ([]string, error)
}

// Standing implements operation.Standing.
func (a approvalStanding) Standing(ctx context.Context, tx store.Tx, t tenant.ID, c operation.StandingClaim) error {
	if c.ApprovedBy == "" {
		return errApproverGone
	}
	who := []string{c.ApprovedBy}
	if c.RequestRef != "" {
		if a.deciders == nil {
			return fmt.Errorf("%w: no approval gate reads the request", operation.ErrStandingUnavailable)
		}
		decided, err := a.deciders(ctx, tx, t.String(), c.RequestRef, c.Operation, c.PlanHash)
		if err != nil {
			return fmt.Errorf("%w: %w", operation.ErrStandingUnavailable, err)
		}
		if len(decided) == 0 {
			return errors.New("server: the request has no recorded approval of this plan")
		}
		who = append(who, decided...)
	}
	for _, id := range who {
		active, err := a.status.Active(ctx, tx, t, id)
		if err != nil {
			return fmt.Errorf("%w: %w", operation.ErrStandingUnavailable, err)
		}
		if !active {
			return errApproverGone
		}
	}
	return nil
}
