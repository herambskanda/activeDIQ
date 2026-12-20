// Package rbactest holds test doubles for rbac. Production code must not import it: ActiveAccounts
// answers that every account may act.
package rbactest

import (
	"context"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ActiveAccounts is an rbac.AccountStatus for tests whose accounts have no store row.
type ActiveAccounts struct{}

// Active reports every account as active.
func (ActiveAccounts) Active(context.Context, tenant.ID, string) (bool, error) { return true, nil }
