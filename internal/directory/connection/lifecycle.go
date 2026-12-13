package connection

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// reasonHookRefused is the audit reason of an activation the activation hook refused.
const reasonHookRefused = "activation_hook_refused"

// ActivationDeniedError is how an ActivationHook refuses because the activator may not be given what
// activation grants. Privilege is a permission name, safe to show.
type ActivationDeniedError struct{ Privilege string }

func (e *ActivationDeniedError) Error() string {
	return "connection: activation denied: missing " + e.Privilege
}

// ActivationRoleError is how an ActivationHook refuses because a role it would grant no longer carries
// only its intended permissions (someone edited it, or took its name). Role is a role name, safe to show.
type ActivationRoleError struct{ Role string }

func (e *ActivationRoleError) Error() string {
	return "connection: activation refused: role " + e.Role + " is not as intended"
}

// hookError marks a failure of the activation hook, as opposed to one of the activation itself.
type hookError struct{ err error }

func (e *hookError) Error() string { return "connection: activation hook: " + e.err.Error() }
func (e *hookError) Unwrap() error { return e.err }

// LateService hands modules the Service that the composition root can only build after they have
// booted. Until it is bound, Get returns nil and the activation hook refuses, so nothing activates
// without its hook.
type LateService struct{ p atomic.Pointer[Service] }

// Bind sets the service.
func (l *LateService) Bind(s *Service) { l.p.Store(s) }

// Get returns the service, or nil before Bind (or on a nil LateService).
func (l *LateService) Get() *Service {
	if l == nil {
		return nil
	}
	return l.p.Load()
}

// ConnectionActivated implements ActivationHook with the bound service's hook and starts the scheduled
// check, for an activation that does not go through Service.Activate (the Tier-0 override).
func (l *LateService) ConnectionActivated(ctx context.Context, tx store.Tx, tid tenant.ID, c Connection, by authority.Chain) error {
	s := l.Get()
	if s == nil {
		return errors.New("connection: no service bound")
	}
	if err := s.activated(ctx, tx, tid, c, by); err != nil {
		return err
	}
	return s.schedule(ctx, tx, tid)
}

// ErrCredentialUnusable: the named credential does not exist, is retired or is bound to another connection.
var ErrCredentialUnusable = errors.New("connection: the credential cannot be bound")

// CredentialRefs binds a connection to its DM-11 credential row inside the creating Step's
// transaction. With generate, it first creates a connector-local reference (no secret) under id ref.
type CredentialRefs interface {
	BindCredential(ctx context.Context, st step.Step, conn ID, ref CredentialID, generate bool) error
}
