package workflow

// Withdraw (FR-15). The requester's own withdrawal cancels the operation; a workflow.admin's rejects it
// through the kernel's system path (K5, withdrawn_by_admin). Only a Request still awaiting a decision is
// withdrawn: one already released may be changing the directory, and is refused.

import (
	"context"
	"crypto/rand"
	"errors"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
)

// kindWithdrawn is the audit kind of a withdrawal, done or refused (FR-26).
const kindWithdrawn audit.Kind = "workflow.request.withdrawn"

// withdrawable says the viewer may be offered the withdrawal of r.
func withdrawable(v requests.Viewer, r store.Request) bool {
	if r.State != requests.StateInReview && r.State != requests.StateInApproval {
		return false
	}
	_, err := requests.Withdraw(r.Snapshot(), requests.Withdrawer{IsRequester: r.RequesterID == v.Principal, IsAdmin: v.Admin})
	return err == nil
}

func notWithdrawable() *apitypes.Problem {
	return apitypes.Conflict("the request can no longer be withdrawn; reload it")
}

func withdrawProblem(err error) error {
	switch {
	case errors.Is(err, store.ErrDisabled):
		return coded(apitypes.NotFound("approval workflows are off"), apitypes.InPath, "", "feature_disabled")
	case errors.Is(err, store.ErrConflict), errors.Is(err, requests.ErrBadTransition), errors.Is(err, operation.ErrConflict),
		errors.Is(err, operation.ErrExpireNotAwait), errors.Is(err, operation.ErrExpireRef):
		return notWithdrawable()
	}
	return err
}

// WithdrawRequest implements api.Handlers.
func (h *Handlers) WithdrawRequest(ctx context.Context, in api.WithdrawRequestInput) (api.WithdrawRequestOutput, error) {
	ctx, d, err := h.decider(ctx)
	if err != nil {
		return nil, err
	}
	if h.Audit == nil {
		return nil, noEngine()
	}
	var req store.Request
	err = h.read(ctx, d.tid, "read request to withdraw", func(ctx context.Context, tx dbstore.Tx) (err error) {
		req, err = party(ctx, tx, d.v, in.RequestID)
		return err
	})
	if err != nil {
		return nil, err
	}
	target, err := requests.Withdraw(req.Snapshot(), requests.Withdrawer{IsRequester: req.RequesterID == d.v.Principal, IsAdmin: d.v.Admin})
	switch {
	case errors.Is(err, requests.ErrWithdrawNeedAdmin):
		if err := h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
			return h.auditWithdraw(ctx, tx, d, req.ID, audit.Denied, "not_permitted")
		}); err != nil {
			return nil, h.fail("audit refused withdrawal", err)
		}
		return nil, apitypes.Forbidden("you cannot withdraw this request")
	case errors.Is(err, requests.ErrNotOpen), errors.Is(err, requests.ErrWithdrawNotAllow):
		return nil, notWithdrawable()
	case err != nil:
		return nil, h.fail("withdraw request", err)
	}
	// Nothing stores a reason yet, and one that is promised to the requester must not be dropped.
	if in.Body != nil && in.Body.Reason != nil {
		return nil, coded(apitypes.Validation("a withdrawal reason cannot be recorded by this version"), apitypes.InBody, "/reason", "invalid_reason")
	}
	if target.ViaKernelK5 {
		err = h.withdrawByAdmin(ctx, d, req, target)
	} else {
		err = h.withdrawOwn(ctx, d, in.RequestID, req, target)
	}
	if err != nil {
		return nil, h.fail("withdraw request", withdrawProblem(err))
	}
	out, err := h.requestDetail(ctx, d.tid, d.v, in.RequestID)
	if err != nil {
		return nil, err
	}
	return api.WithdrawRequest200{Body: out}, nil
}

// withdrawOwn cancels the requester's operation, then records it. An operation already cancelled is what
// an earlier call leaves when recording failed; the completion consumer may also record it first.
func (h *Handlers) withdrawOwn(ctx context.Context, d decider, id apitypes.UUID, r store.Request, target requests.WithdrawTarget) error {
	status, err := h.Kernel.StatusOf(ctx, d.tid, r.OperationID)
	if err != nil {
		return err
	}
	switch status.State {
	case operation.OpCancelled:
	case operation.OpAwaitingApproval:
		state, err := h.Kernel.Cancel(ctx, d.tid, humanChain(d.v.Principal), r.OperationID)
		if err != nil {
			return err
		}
		if state != operation.OpCancelled {
			return nil // released meanwhile and now stopping: the completion consumer records how it ends
		}
	default:
		return notWithdrawable()
	}
	return h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
		if _, err := store.ShareEnabled(ctx, tx, d.tid.String()); err != nil {
			return err
		}
		cur, err := party(ctx, tx, d.v, id)
		if err != nil {
			return err
		}
		if cur.State != target.To {
			if err := store.MoveTo(ctx, tx, d.tid.String(), store.Move{ID: cur.ID, Version: cur.Version, To: target.To, Stage: cur.Stage}); err != nil {
				return err
			}
		}
		return h.auditWithdraw(ctx, tx, d, r.ID, audit.Success, "")
	})
}

// withdrawByAdmin rejects the operation and records the Request withdrawn in one transaction.
func (h *Handlers) withdrawByAdmin(ctx context.Context, d decider, r store.Request, target requests.WithdrawTarget) error {
	return h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
		on, err := store.ShareEnabled(ctx, tx, d.tid.String())
		if err != nil {
			return err
		}
		if !on {
			return store.ErrDisabled
		}
		if err := h.Kernel.ExpireRequestTx(ctx, tx, d.tid, operation.Expiry{Operation: r.OperationID,
			ExpireCall: operation.ExpireCall{Reason: operation.ExpireReason(target.ExpireReason), RequestRef: r.ID},
			Admin:      humanChain(d.v.Principal).Requester}); err != nil {
			return err
		}
		if err := store.MoveTo(ctx, tx, d.tid.String(), store.Move{ID: r.ID, Version: r.Version, To: target.To,
			EndReason: target.ExpireReason, Stage: r.Stage}); err != nil {
			return err
		}
		return h.auditWithdraw(ctx, tx, d, r.ID, audit.Success, "")
	})
}

func (h *Handlers) auditWithdraw(ctx context.Context, tx dbstore.Tx, d decider, id string, o audit.Outcome, reason string) error {
	return h.Audit.Append(ctx, tx, audit.Event{ID: rand.Text(), At: time.Now().UTC(), Kind: kindWithdrawn,
		Actor:  authority.Chain{Requester: humanChain(d.v.Principal).Requester},
		Target: authority.TargetRef{GUID: id, Class: "workflow_request"}, Component: "workflow", Outcome: o, Reason: reason,
		Details: []chain.Detail{{Key: "admin", Value: strconv.FormatBool(d.v.Admin)}}})
}
