package helpdesk

import (
	"context"
	"errors"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ResetPermission is the permission a technician needs over the target to verify a caller: the one that
// resets the caller's password (ENH-09 4.15, P8). Verifying a caller is the first step of that reset.
const ResetPermission = "objects.user.reset_password"

// ScopeCheck decides whether the technician holds permission over the target under the OU scope of their
// assignment, from the live ancestry of the target. rbac implements it in the composition root. An error
// is a deny.
type ScopeCheck interface {
	Holds(ctx context.Context, t tenant.ID, technician string, permission string, target Target) (bool, error)
}

// Identities maps a console account to the directory object that human is, if any (a technician who is
// also a directory user). An unlinked account is (nil, nil); an unreadable link is an error.
type Identities interface {
	DirectoryObject(ctx context.Context, t tenant.ID, technician string) (*Target, error)
}

type authorizer struct {
	scope ScopeCheck
	ids   Identities
}

// NewAuthorizer returns the Authorizer port: OU-scoped reset permission, and no verifying oneself.
func NewAuthorizer(scope ScopeCheck, ids Identities) (Authorizer, error) {
	if scope == nil || ids == nil {
		return nil, errors.New("helpdesk: authorizer needs a scope check and an identity map")
	}
	return authorizer{scope, ids}, nil
}

func (a authorizer) MayVerify(ctx context.Context, t tenant.ID, technician string, target Target) (*Target, error) {
	if t.IsZero() || technician == "" {
		return nil, ErrNotAuthorised
	}
	ok, err := a.scope.Holds(ctx, t, technician, ResetPermission, target)
	if err != nil || !ok {
		return nil, ErrNotAuthorised
	}
	self, err := a.ids.DirectoryObject(ctx, t, technician)
	if err != nil { // cannot rule out self-verification: deny
		return nil, ErrNotAuthorised
	}
	if self != nil && sameTarget(*self, target) {
		return nil, ErrNotAuthorised
	}
	return self, nil
}

func sameTarget(a, b Target) bool {
	return lower(a.ConnectionID) == lower(b.ConnectionID) && lower(a.ObjectGUID) == lower(b.ObjectGUID)
}
