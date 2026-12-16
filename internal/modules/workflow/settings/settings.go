// Package settings holds the order of operations of setWorkflowEnabled (M2d-F1 S1, decisions 9 and
// 10): a direct audited settings write, not an Action. It is pure logic over small interfaces; the
// PostgreSQL store, the real lock and the kernel's ExpireRequest are supplied by a later slice.
package settings

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// DrainReason is the ExpireRequest reason used for every open Request when the switch goes off.
const DrainReason = "feature_disabled"

// AuditKind is the audit kind of an effective change. An unchanged value writes no event.
const AuditKind = "workflow.settings.changed"

// Typed errors: ErrForbidden is 403 forbidden, ErrStepUpRequired is 403 step_up_required.
var (
	ErrForbidden      = errors.New("workflow settings: forbidden")
	ErrStepUpRequired = errors.New("workflow settings: step-up required")
)

// Actor is the real human behind the call (never a token or automation principal).
type Actor struct {
	Tenant    tenant.ID
	Principal string
	Session   string
}

// Authorizer checks workflow.admin server-side, deny by default.
type Authorizer interface {
	HasWorkflowAdmin(ctx context.Context, a Actor) (bool, error)
}

// StepUp checks that the session proved a fresh authenticator code. It must return
// ErrStepUpRequired (or an error wrapping it) when the proof is missing or stale. It is called in
// both directions, before any lock is taken.
type StepUp interface {
	FreshSession(ctx context.Context, a Actor) error
}

// Store opens the one transaction of a change.
type Store interface {
	Begin(ctx context.Context, tid tenant.ID) (Tx, error)
}

// Tx is one transaction. Rollback after Commit is a no-op.
type Tx interface {
	// LockSettings reads the tenant's switch with the row locked FOR UPDATE.
	LockSettings(ctx context.Context) (enabled bool, err error)
	// ExpireOpenRequests ends every open Request through ExpireRequest with the reason, in this
	// transaction, and returns how many it drained.
	ExpireOpenRequests(ctx context.Context, reason string) (int, error)
	// WriteEnabled stores the new value and the last-change columns the banner reads.
	WriteEnabled(ctx context.Context, enabled bool, by Actor, drained int) error
	// Audit appends the audit event in this transaction.
	Audit(ctx context.Context, e Event) error
	Commit(ctx context.Context) error
	Rollback(ctx context.Context) error
}

// Event is the audit event. It carries no secret and no comment text.
type Event struct {
	Kind    string
	Actor   Actor
	From    bool
	To      bool
	Drained int
}

// Result is what the handler returns.
type Result struct {
	Enabled bool
	Changed bool
	Drained int
}

// Deps are the collaborators.
type Deps struct {
	Auth   Authorizer
	StepUp StepUp
	Store  Store
}

// SetWorkflowEnabled runs the change in the fixed order: workflow.admin check, step-up (both
// directions, before any lock), begin, lock FOR UPDATE, an unchanged value returns with no write and
// no event, expire open Requests when turning off, write, audit, commit. Any error after begin
// rolls back, so a failed drain or audit leaves the switch as it was.
func SetWorkflowEnabled(ctx context.Context, d Deps, actor Actor, want bool) (res Result, err error) {
	ok, err := d.Auth.HasWorkflowAdmin(ctx, actor)
	if err != nil {
		return Result{}, fmt.Errorf("workflow settings: check permission: %w", err)
	}
	if !ok {
		return Result{}, ErrForbidden
	}
	if err := d.StepUp.FreshSession(ctx, actor); err != nil {
		if errors.Is(err, ErrStepUpRequired) {
			return Result{}, err
		}
		return Result{}, fmt.Errorf("workflow settings: step-up: %w", err)
	}
	tx, err := d.Store.Begin(ctx, actor.Tenant)
	if err != nil {
		return Result{}, fmt.Errorf("workflow settings: begin: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			if rbErr := tx.Rollback(ctx); rbErr != nil && err == nil {
				err = fmt.Errorf("workflow settings: rollback: %w", rbErr)
			}
		}
	}()
	cur, err := tx.LockSettings(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("workflow settings: lock: %w", err)
	}
	if cur == want {
		return Result{Enabled: cur}, nil
	}
	drained := 0
	if !want {
		if drained, err = tx.ExpireOpenRequests(ctx, DrainReason); err != nil {
			return Result{}, fmt.Errorf("workflow settings: drain open requests: %w", err)
		}
	}
	if err = tx.WriteEnabled(ctx, want, actor, drained); err != nil {
		return Result{}, fmt.Errorf("workflow settings: write: %w", err)
	}
	if err = tx.Audit(ctx, Event{Kind: AuditKind, Actor: actor, From: cur, To: want, Drained: drained}); err != nil {
		return Result{}, fmt.Errorf("workflow settings: audit: %w", err)
	}
	if err = tx.Commit(ctx); err != nil {
		return Result{}, fmt.Errorf("workflow settings: commit: %w", err)
	}
	committed = true
	return Result{Enabled: want, Changed: true, Drained: drained}, nil
}
