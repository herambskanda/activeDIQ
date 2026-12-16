package operation

import (
	"context"
	"errors"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// CheckDecision is CheckDecider for an actual decision attempt (approve or pass) rather than an
// eligibility question: a sock-puppet refusal raises the alert the final approval would (rule 8).
func (r *Runner) CheckDecision(ctx context.Context, t tenant.ID, opID string, ap Approval, kind DeciderKind) error {
	err := r.CheckDecider(ctx, t, opID, ap, kind)
	if !errors.Is(err, ErrSockPuppet) {
		return err
	}
	var op opRecord
	if lerr := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (e error) {
		op, e = loadOp(ctx, tx, t, opID, false)
		return e
	}); lerr != nil {
		return errors.Join(err, lerr)
	}
	// The same rules again, this time loud. The refusal above stands whatever this answers.
	_ = r.checkApprover(ctx, op, ap, false)
	return err
}
