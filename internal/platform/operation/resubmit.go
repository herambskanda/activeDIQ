package operation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Refusals of ResubmitDirectory. Each is a reason the stored operation cannot be planned again, never a
// partial result.
var (
	// ErrResubmitRefused: the source operation is not one that may be resubmitted (not rejected, an origin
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
	var src opRecord
	if err := actor.Validate(); err != nil || t.IsZero() || srcOp == "" {
		return src, fmt.Errorf("%w: a resubmission needs a tenant, a requester and a source operation", ErrInvalid)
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
	if src.State != OpRejected || !resubmitOrigins[src.Origin] || len(src.Input) == 0 {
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
	src, err := r.resubmitSource(ctx, t, actor, srcOp)
	if err != nil {
		return Submission{}, err
	}
	// linkRef must be the Request the gate opened for srcOp: same tenant (srcOp was loaded under t) and
	// same requester (checked by resubmitSource). A Request of another operation is never a source.
	if src.RequestRef != linkRef {
		return Submission{}, fmt.Errorf("%w: the request is not the one opened for the source operation", ErrInvalid)
	}
	req := Request{Tenant: t, Actor: actor, Action: src.Action, Input: Input(src.Input), Origin: src.Origin,
		FreshStepUp: freshStepUp, LinkRef: linkRef}
	if clientKey != "" {
		sum := sha256.Sum256([]byte("resubmit\x00" + linkRef + "\x00" + clientKey))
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
