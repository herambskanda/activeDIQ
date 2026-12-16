package operation

// Approve-then-apply for a held Store operation (ADR-0005 rule 8, ADR-0004 rule 14): SubmitStore
// persists a held plan as awaiting_approval; this releases it. Nothing was applied at submit, so the
// approval re-plans against the live state, re-authorises the initiator chain, and applies in one
// transaction. A plan that changed since the approver saw it is refused (ErrStalePlanHash).

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ApproveStore approves the plan hash of a Store operation awaiting approval and applies it: the
// approver rules of Approve hold (interactive human outside the initiator chain, fresh step-up for a
// StepUp or Irreversible operation, not tied to the initiator, operation.approve over every item).
// The operation is re-planned and its initiator chain re-authorised on live facts; the approval, every
// step, and the success events commit in one transaction, or nothing does. A re-plan that yields a
// different hash is ErrStalePlanHash and the operation stays awaiting approval; a re-authorisation
// refusal is ErrDenied, audited, and leaves it awaiting too. An operation held by a workflow Request
// is released only by ApproveStoreRequest.
func (r *Runner) ApproveStore(ctx context.Context, t tenant.ID, opID, planHash string, ap Approval) (Result, error) {
	return r.approveStore(ctx, t, opID, planHash, "", ap)
}

// ApproveStoreRequest is the gate's callback for a Store operation a workflow Request claimed.
func (r *Runner) ApproveStoreRequest(ctx context.Context, t tenant.ID, opID, planHash, requestRef string, ap Approval) (Result, error) {
	if requestRef == "" {
		return Result{}, ErrApprovalByRequest
	}
	return r.approveStore(ctx, t, opID, planHash, requestRef, ap)
}

func (r *Runner) approveStore(ctx context.Context, t tenant.ID, opID, planHash, viaRequest string, ap Approval) (Result, error) {
	if !uuidText.MatchString(opID) || t.IsZero() {
		return Result{}, fmt.Errorf("%w: approval needs a tenant and an operation UUID", ErrInvalid)
	}
	var op opRecord
	var targets []authority.TargetRef
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		if op, err = loadOp(ctx, tx, t, opID, false); err != nil {
			return err
		}
		targets, err = loadItemTargets(ctx, tx, t, opID)
		return err
	})
	if err != nil {
		return Result{}, err
	}
	switch {
	case op.State != OpAwaitingApproval:
		return Result{}, ErrNotAwaiting
	case op.RequestRef != viaRequest:
		return Result{}, ErrApprovalByRequest
	case planHash == "" || planHash != op.PlanHash:
		return Result{}, ErrStalePlanHash
	}
	if err := refuseUnclaimedITSM(op); err != nil {
		return Result{}, err
	}
	act, d, err := r.storeAction(op.Action)
	if err != nil {
		return Result{}, err
	}
	if d.SecretInput || len(op.Input) == 0 {
		// The input of a secret-bearing Action is never stored, so it cannot be planned again.
		return Result{}, fmt.Errorf("%w: %q has no stored input to re-plan", ErrInvalid, d.ID)
	}
	steps0, err := r.storedPlans(ctx, t, opID)
	if err != nil {
		return Result{}, err
	}
	if err := r.checkApprover(ctx, op, ap, d.NeedsStepUp(Input(op.Input)) || worst(steps0) == Irreversible); err != nil {
		return Result{}, err
	}
	// operation.approve over every item, on live facts: a Store target reads none (empty facts).
	scope := &run{r: r, d: Descriptor{Permission: PermApprove, Target: TargetStore},
		req: Request{Tenant: t, Actor: authority.Chain{Requester: ap.Principal}}}
	for _, tr := range targets {
		if _, err := scope.authorise(ctx, tr); err != nil {
			return Result{}, fmt.Errorf("%w: %w", ErrNotApprover, err)
		}
	}
	u := &run{r: r, act: act, d: d, eventID: r.cfg.NewID(), persist: true, req: Request{
		Tenant: t, Actor: op.Chain, Action: op.Action, Input: Input(op.Input), Operation: step.OperationID(opID),
		FreshStepUp: op.StepUpFresh, Pins: op.Pins, DSAs: op.DSAs, Origin: op.Origin, MaxObjects: op.MaxObjects}}
	res, err := u.applyApproved(ctx, op, ap)
	if err != nil {
		if errors.Is(err, ErrStalePlanHash) || errors.Is(err, ErrNotAwaiting) || errors.Is(err, ErrNotFound) {
			return Result{}, err // nothing was attempted: no failure event
		}
		return Result{}, u.recordFailure(ctx, err)
	}
	return res, nil
}

func (r *Runner) storedPlans(ctx context.Context, t tenant.ID, opID string) ([]StepPlan, error) {
	var rows []stepRow
	err := r.cfg.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) (err error) {
		rows, err = loadSteps(ctx, tx, t, opID)
		return err
	})
	if err != nil {
		return nil, err
	}
	steps := make([]StepPlan, len(rows))
	for i, sr := range rows {
		steps[i] = sr.Plan
	}
	return steps, nil
}

// applyApproved re-plans, re-authorises and applies a held operation in one transaction.
func (u *run) applyApproved(ctx context.Context, op opRecord, ap Approval) (Result, error) {
	steps, err := u.planSteps(ctx)
	if err != nil {
		return Result{}, err
	}
	if u.planHash != op.PlanHash {
		return Result{}, ErrStalePlanHash // the state moved since it was held: the approval is for another plan
	}
	for _, sp := range steps {
		u.failTgt = sp.Target
		if _, err := u.authorise(ctx, sp.Target); err != nil {
			return Result{}, err
		}
		if err := u.authoriseAlso(ctx, sp); err != nil {
			return Result{}, err
		}
	}
	t, opID := u.req.Tenant, string(u.req.Operation)
	// The row does not carry this approval yet: the run does, for the check before each mint.
	u.approval = claimOf(op)
	u.approval.Operation, u.approval.ApprovedBy = opID, string(ap.Principal.ID)
	res := Result{Operation: u.req.Operation, PlanHash: u.planHash, Action: u.d.ID}
	err = u.r.alerted(ctx, t, u.r.txFor(t), func(ctx context.Context, tx store.Tx, raise raiser) error {
		res.Steps = res.Steps[:0]
		cur, err := loadOp(ctx, tx, t, opID, true)
		if err != nil {
			return err
		}
		if cur.State != OpAwaitingApproval {
			return ErrNotAwaiting
		}
		if cur.PlanHash != op.PlanHash || cur.Revision != op.Revision {
			return ErrStalePlanHash
		}
		if _, err := tx.Exec(ctx, `UPDATE public.operations SET approved_by = $3, approved_plan_hash = $4, approved_at = now()
WHERE tenant_id = $1::uuid AND id = $2::uuid`, t.String(), opID, string(ap.Principal.ID), op.PlanHash); err != nil {
			return fmt.Errorf("operation: recording approval: %w", err)
		}
		from := OpAwaitingApproval
		for _, to := range []OperationState{OpApproved, OpQueued, OpRunning} {
			if err := setOperationState(ctx, tx, t, opID, from, to); err != nil {
				return err
			}
			from = to
		}
		for i, sp := range steps {
			if err := setItemState(ctx, tx, t, opID, i, ItemPlanned, ItemRunning, ""); err != nil {
				return err
			}
			sr, err := u.applyOne(ctx, tx, i, sp)
			if err != nil {
				return err
			}
			res.Steps = append(res.Steps, sr)
			key := sr.Key
			attempt, _, err := claimStep(ctx, tx, t, key, u.r.cfg.Lease)
			if err != nil {
				return err
			}
			out, _ := json.Marshal(sr.Outcome, json.Deterministic(true))
			if ok, err := recordStep(ctx, tx, t, key, attempt, StepApplying, StepApplied, "", false, out); err != nil || !ok {
				return errors.Join(ErrConflict, err)
			}
			if ok, err := recordStep(ctx, tx, t, key, attempt, StepApplied, StepVerified, "", false, nil); err != nil || !ok {
				return errors.Join(ErrConflict, err)
			}
			if err := setItemState(ctx, tx, t, opID, i, ItemRunning, ItemSucceeded, ""); err != nil {
				return err
			}
		}
		if err := setOperationState(ctx, tx, t, opID, OpRunning, OpSucceeded); err != nil {
			return err
		}
		if err := u.r.emit(ctx, tx, audit.Event{ID: "op-" + opID + "-approved-" + op.PlanHash[:12], Kind: KindOperationApproved,
			Actor: authority.Chain{Requester: ap.Principal}, Key: step.Key{Operation: u.req.Operation},
			Outcome: audit.Success, PlanHash: op.PlanHash, Details: detail("hold_reason", string(cur.Hold), "initiator", string(cur.Chain.Requester.ID))}); err != nil {
			return err
		}
		return u.platformAlert(ctx, tx, raise)
	})
	if err != nil {
		return Result{}, err
	}
	res.State = OpSucceeded
	return res, nil
}
