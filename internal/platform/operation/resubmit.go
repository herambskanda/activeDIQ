package operation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Refusals of ResubmitDirectory. Each is a reason the stored operation cannot be planned again, never a
// partial result.
var (
	// ErrResubmitRefused: the source operation is not one that may be resubmitted or retried (not rejected, or
	// partially succeeded or failed, an origin
	// whose approver and size rules would be lost, a secret input, not a Directory action).
	ErrResubmitRefused = errors.New("operation: this operation cannot be resubmitted")
	// ErrLinkedTooLarge: a resubmission is planned inline, so a plan beyond one chunk is refused.
	ErrLinkedTooLarge = errors.New("operation: a resubmission is larger than one plan chunk")
)

// resubmitOrigins are the origins a resubmission may replay. ITSM and automation carry approver and size
// rules a replay would lose; the others do not come from an admin's own request.
var resubmitOrigins = map[string]bool{OriginConsole: true, OriginAPI: true, OriginCSV: true}

// resubmitSource loads the operation a resubmission replays and applies every refusal that depends on it
// alone. It reads and writes nothing else.
func (r *Runner) resubmitSource(ctx context.Context, t tenant.ID, actor authority.Chain, srcOp string) (opRecord, error) {
	return r.linkedSource(ctx, t, actor, srcOp, OpRejected)
}

// linkedSource is resubmitSource for any replay of a stored operation: states are the source states the
// replay accepts (rejected for a resubmission, partially succeeded or failed for a retry).
func (r *Runner) linkedSource(ctx context.Context, t tenant.ID, actor authority.Chain, srcOp string, states ...OperationState) (opRecord, error) {
	var src opRecord
	if err := actor.Validate(); err != nil || t.IsZero() || srcOp == "" {
		return src, fmt.Errorf("%w: a replay needs a tenant, a requester and a source operation", ErrInvalid)
	}
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		src, err = loadOp(ctx, tx, t, srcOp, false)
		return err
	})
	if err != nil {
		return src, err
	}
	if src.Chain.Requester.ID != actor.Requester.ID || src.Chain.Requester.Kind != actor.Requester.Kind {
		return src, fmt.Errorf("%w: only the requester resubmits an operation", ErrDenied)
	}
	if !slices.Contains(states, src.State) || !resubmitOrigins[src.Origin] || len(src.Input) == 0 {
		return src, ErrResubmitRefused
	}
	act, ok := r.cfg.Registry.Lookup(src.Action)
	if !ok {
		return src, fmt.Errorf("%w: %q", ErrUnknown, src.Action)
	}
	if d := act.Describe(); d.SecretInput || d.Target == TargetStore || d.Target == TargetComposite {
		return src, ErrResubmitRefused
	}
	return src, nil
}

// CanResubmit reports, as nil, that the actor may resubmit the rejected operation srcOp; otherwise the
// refusal ResubmitDirectory would give. It plans nothing.
func (r *Runner) CanResubmit(ctx context.Context, t tenant.ID, actor authority.Chain, srcOp string) error {
	_, err := r.resubmitSource(ctx, t, actor, srcOp)
	return err
}

// ResubmitDirectory plans the stored input of the rejected operation srcOp again as a new operation
// linked to the workflow Request linkRef. The new operation is always held by the kernel
// (HoldLinkedRequest): it is released only by an approval, whatever the gate answers, and a gate that
// cannot route it denies it. Only the requester of srcOp may resubmit it; the actor's current scope and
// permission are checked on every target by the normal submit. clientKey is the caller's
// Idempotency-Key; the stored key is a hash of it with the source Request, so a repeat returns the same
// operation and the same key on another source is a new call. admit runs just before a new operation is
// created, not for a repeat; an error from it refuses the call and creates nothing.
func (r *Runner) ResubmitDirectory(ctx context.Context, t tenant.ID, actor authority.Chain, srcOp, linkRef, clientKey string, freshStepUp bool, admit func(context.Context) error) (Submission, error) {
	if linkRef == "" {
		return Submission{}, fmt.Errorf("%w: a resubmission needs its source request", ErrInvalid)
	}
	return r.submitLinked(ctx, t, actor, "resubmit", "", srcOp, linkRef, clientKey, freshStepUp, admit)
}

// submitLinked is the one path of a resubmission and a retry: kind ("resubmit" or "retry") keys the
// idempotency hash, and retry is the source operation id of a retry (empty for a resubmission), stored
// write-once on the new operation so every plan and re-plan keeps only that operation's failed items.
func (r *Runner) submitLinked(ctx context.Context, t tenant.ID, actor authority.Chain, kind, retry, srcOp, linkRef, clientKey string, freshStepUp bool, admit func(context.Context) error) (Submission, error) {
	states := []OperationState{OpRejected}
	if retry != "" {
		states = []OperationState{OpPartiallySucceeded, OpFailed}
	}
	src, err := r.linkedSource(ctx, t, actor, srcOp, states...)
	if err != nil {
		return Submission{}, err
	}
	// linkRef must be the Request the gate opened for srcOp: same tenant (srcOp was loaded under t) and
	// same requester (checked by resubmitSource). A Request of another operation is never a source.
	if src.RequestRef != linkRef {
		return Submission{}, fmt.Errorf("%w: the request is not the one opened for the source operation", ErrInvalid)
	}
	req := Request{Tenant: t, Actor: actor, Action: src.Action, Input: Input(src.Input), Origin: src.Origin,
		FreshStepUp: freshStepUp, LinkRef: linkRef, RetryOf: retry}
	if clientKey != "" {
		sum := sha256.Sum256([]byte(kind + "\x00" + linkRef + "\x00" + clientKey))
		req.IdempotencyKey = hex.EncodeToString(sum[:])
	}
	hit, err := r.idempotentHit(ctx, req)
	if err != nil {
		return Submission{}, err
	}
	if hit == nil && admit != nil {
		if err := admit(ctx); err != nil {
			return Submission{}, err
		}
	}
	return r.SubmitDirectory(ctx, req)
}
