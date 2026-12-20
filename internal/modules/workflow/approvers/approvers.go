// Package approvers decides which recorded approvals still count when an operation executes: an
// approval does not count once the approver's console account is disabled or deleted.
package approvers

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// AccountStatus reports whether an account is active now. Invited, disabled, deleted, unknown and
// another tenant's accounts are not. It has the shape of rbac.OwnerStatus, which the server serves.
type AccountStatus interface {
	Active(ctx context.Context, tx store.Tx, t tenant.ID, account string) (bool, error)
}

// ErrNoStatus is returned when there is no account source to ask.
var ErrNoStatus = errors.New("workflow approvers: no account status source")

// Counted returns the approvers whose approval still counts. An approver whose account is not active
// or cannot be looked up is left out. A lookup error is also returned, for the caller to alert on;
// the returned list never includes the account it failed for. The caller must then check quorum and
// coverage against the returned list only, and refuse to execute when they are no longer met.
func Counted(ctx context.Context, status AccountStatus, tx store.Tx, t tenant.ID, approvers []string) ([]string, error) {
	if status == nil {
		return nil, ErrNoStatus
	}
	var counted []string
	var failed []error
	for _, a := range approvers {
		if a == "" {
			continue
		}
		active, err := status.Active(ctx, tx, t, a)
		if err != nil {
			failed = append(failed, fmt.Errorf("workflow approvers: account status: %w", err))
			continue
		}
		if active {
			counted = append(counted, a)
		}
	}
	return counted, errors.Join(failed...)
}
