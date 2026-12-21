package operation

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// expirySystem is the audit actor of an expiry no human performed.
var expirySystem = authority.Principal{ID: "workflow", Kind: authority.System}

// Expiry asks the system path to end an operation awaiting a Request's approval.
type Expiry struct {
	Operation string
	ExpireCall
	// Admin is the human who withdrew; required for withdrawn_by_admin and ignored otherwise.
	Admin authority.Principal
}

// ExpireRequest rejects an operation awaiting approval with no approver (ADR-0005 amendment M2d-F1,
// K5), in its own transaction.
func (r *Runner) ExpireRequest(ctx context.Context, t tenant.ID, e Expiry) error {
	return r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		return r.ExpireRequestTx(ctx, tx, t, e)
	})
}

// ExpireRequestTx is ExpireRequest inside the caller's tenant transaction, with the same checks and
// audit.
func (r *Runner) ExpireRequestTx(ctx context.Context, tx store.Tx, t tenant.ID, e Expiry) error {
	if !uuidText.MatchString(e.Operation) || t.IsZero() {
		return fmt.Errorf("%w: an expiry needs a tenant and an operation UUID", ErrInvalid)
	}
	op, err := loadOp(ctx, tx, t, e.Operation, true)
	if err != nil {
		return err
	}
	// No operation records an external_ref connection yet, so the source reasons are always refused.
	who, err := checkExpire(e.ExpireCall, ExpireFacts{RequestRef: op.RequestRef, AwaitingApproval: op.State == OpAwaitingApproval,
		Queued: op.State == OpQueued, Origin: op.Origin})
	if err != nil {
		return err
	}
	actor := expirySystem
	if who == ExpireActorHuman {
		if e.Admin.ID == "" || e.Admin.Kind != authority.Human {
			return fmt.Errorf("%w: %s needs the human who acted", ErrInvalid, e.Reason)
		}
		actor = e.Admin
	}
	if err := setOperationState(ctx, tx, t, op.ID, OpAwaitingApproval, OpRejected); err != nil {
		return err
	}
	if err := r.cancelPlanned(ctx, tx, t, op.ID); err != nil {
		return err
	}
	if err := deleteOperationSecrets(ctx, tx, t, op.ID); err != nil {
		return err
	}
	return r.emit(ctx, tx, audit.Event{ID: "op-" + op.ID + "-rejected", Kind: KindOperationRejected,
		Actor: authority.Chain{Requester: actor}, Key: step.Key{Operation: step.OperationID(op.ID)},
		Outcome: audit.Denied, Reason: string(e.Reason), PlanHash: op.PlanHash})
}
