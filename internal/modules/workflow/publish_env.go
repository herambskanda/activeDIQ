package workflow

import (
	"context"
	"errors"
	"slices"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// errNoManagerResolution refuses manager assignees: nothing yet lists the managers without an account.
var errNoManagerResolution = errors.New("workflow: manager assignees cannot be reviewed")

// publishEnv is the publish review's lookups (definitions.Env). It answers only what it can prove and
// says "not there" for the rest, so the review refuses: actions, scopes, requester roles and groups,
// and group or non-owner role assignees are all unresolved for now.
type publishEnv struct {
	tx     dbstore.Tx
	tenant tenant.ID
	status rbac.OwnerStatus
	owners []string
}

var _ definitions.Env = (*publishEnv)(nil)

func newPublishEnv(ctx context.Context, tx dbstore.Tx, tid tenant.ID, status rbac.OwnerStatus) (*publishEnv, error) {
	if status == nil {
		return nil, errors.New("workflow: no account status port")
	}
	// TenantOwners takes the owner lock: the publish writes on the strength of this set.
	owners, err := rbac.Owners{}.TenantOwners(ctx, tx, tid)
	if err != nil {
		return nil, err
	}
	return &publishEnv{tx: tx, tenant: tid, status: status, owners: owners}, nil
}

// KnownAction is false for every id: the module has no view of the Action registry.
func (*publishEnv) KnownAction(context.Context, string) (bool, error) { return false, nil }

func (*publishEnv) Scope(context.Context, definitions.Scope) (definitions.Scope, bool, error) {
	return definitions.Scope{}, false, nil
}

func (*publishEnv) Role(context.Context, string) (string, bool, error)  { return "", false, nil }
func (*publishEnv) Group(context.Context, string) (string, bool, error) { return "", false, nil }

func (e *publishEnv) Resolve(ctx context.Context, a definitions.Assignee) ([]definitions.Account, error) {
	var ids []string
	switch {
	case a.Kind == definitions.AssigneeRole && a.ID == rbac.TenantOwnerRole:
		ids = e.owners
	case a.Kind == definitions.AssigneeAccount:
		if _, err := parseUUID(a.ID); err != nil {
			return nil, nil
		}
		ids = []string{a.ID}
	}
	var out []definitions.Account
	for _, id := range ids {
		active, err := e.status.Active(ctx, e.tx, e.tenant, id)
		if err != nil {
			return nil, err
		}
		if active {
			out = append(out, definitions.Account{ID: id, Kind: authority.Human})
		}
	}
	return out, nil
}

// MayApprove counts only tenant owners, who hold operation.approve over everything. A narrower grant is
// not judged here, so it does not count.
func (e *publishEnv) MayApprove(_ context.Context, account string, _ definitions.AppliesTo) (bool, error) {
	return slices.Contains(e.owners, account), nil
}

func (*publishEnv) ManagersWithoutAccount(context.Context, definitions.AppliesTo) (int, []string, error) {
	return 0, nil, errNoManagerResolution
}
