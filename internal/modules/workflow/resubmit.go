package workflow

// Resubmit (FR-14). A rejected or expired Request is submitted again by its requester as a new Request
// linked to it (previousRequestId). The stored input is replayed: the contract has no body, so nothing is
// edited. The new operation is planned afresh and held by the kernel (operation.HoldLinkedRequest), so it
// goes through approval again and can never run unapproved; a plan no published definition covers is
// refused, not allowed. The source Request is not changed.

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
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// kindResubmitted is the audit kind of a resubmission, done or refused (FR-26).
const kindResubmitted audit.Kind = "workflow.request.resubmitted"

// Reason codes of a refused resubmission, recorded in the audit event.
const (
	reasonNotResubmittable = "not_resubmittable"
	reasonAlreadyResubmit  = "already_resubmitted"
	reasonNotSupported     = "not_supported"
	reasonNoWorkflow       = "no_workflow_covers"
	reasonNoChange         = "no_change"
	reasonTooLarge         = "too_large"
)

// resubmittable says the viewer may be offered the resubmission of r: the Request is theirs, rejected or
// expired, has no live resubmission, and the kernel can replay its operation.
func (h *Handlers) resubmittable(ctx context.Context, tid tenant.ID, v requests.Viewer, r store.Request) bool {
	if h.Runner == nil || h.Audit == nil || r.RequesterID != v.Principal || requests.CanResubmit(r.Snapshot(), true) != nil {
		return false
	}
	if h.Runner.CanResubmit(ctx, tid, humanChain(v.Principal), r.OperationID) != nil {
		return false
	}
	live := true
	err := h.DB.WithTenant(ctx, tid, func(ctx context.Context, tx dbstore.Tx) error {
		_, found, err := store.LiveChild(ctx, tx, tid.String(), r.ID)
		live = found
		return err
	})
	return err == nil && !live
}

// ResubmitRequest implements api.Handlers.
func (h *Handlers) ResubmitRequest(ctx context.Context, in api.ResubmitRequestInput) (api.ResubmitRequestOutput, error) {
	ctx, d, err := h.decider(ctx)
	if err != nil {
		return nil, err
	}
	if h.Audit == nil || h.Runner == nil {
		return nil, noEngine()
	}
	var src store.Request
	err = h.read(ctx, d.tid, "read request to resubmit", func(ctx context.Context, tx dbstore.Tx) (err error) {
		src, err = party(ctx, tx, d.v, in.RequestID)
		return err
	})
	if err != nil {
		return nil, err
	}
	// Only the requester resubmits: every other party, an admin too, is told there is no such request.
	if src.RequesterID != d.v.Principal {
		return nil, noSuchRequest()
	}
	if err := requests.CanResubmit(src.Snapshot(), true); err != nil {
		return nil, h.refuseResubmit(ctx, d, src, reasonNotResubmittable, apitypes.Conflict("the request can no longer be resubmitted; reload it"))
	}
	fresh := false
	if h.FreshStepUp != nil {
		if fresh, err = h.FreshStepUp(ctx, d.tid, d.p.SessionID); err != nil {
			return nil, h.fail("check step-up", err)
		}
	}
	admit := func(ctx context.Context) error {
		return h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
			on, err := store.Enabled(ctx, tx, d.tid.String())
			if err != nil {
				return err
			}
			if !on {
				return store.ErrDisabled
			}
			if _, found, err := store.LiveChild(ctx, tx, d.tid.String(), src.ID); err != nil || found {
				if err == nil {
					err = store.ErrLiveChild
				}
				return err
			}
			return nil
		})
	}
	chainOf := humanChain(d.v.Principal)
	sub, err := h.Runner.ResubmitDirectory(ctx, d.tid, chainOf, src.OperationID, src.ID, in.IdempotencyKey, fresh, admit)
	if err != nil {
		return nil, h.resubmitError(ctx, d, src, err)
	}
	var newID string
	err = h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) (err error) {
		newID, _, err = store.IDOfOperation(ctx, tx, d.tid.String(), string(sub.Operation))
		return err
	})
	if err != nil {
		return nil, h.fail("read resubmitted request", err)
	}
	if newID == "" {
		// No Request was opened. Whatever the kernel left is never run: cancel it, then say why.
		if sub.State != operation.OpRejected && sub.State != operation.OpNoChange {
			h.dropOperation(ctx, d, sub.Operation)
		}
		return nil, h.refuseResubmit(ctx, d, src, noRequestReason(sub.State), noRequestProblem(sub.State))
	}
	if !sub.Duplicate {
		if err := h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
			return h.auditResubmit(ctx, tx, d, src.ID, newID, string(sub.Operation), sub.Items, audit.Success, "")
		}); err != nil {
			// Fail closed: a resubmission that cannot be audited is withdrawn, not left waiting for approval.
			h.abandon(ctx, d, newID, string(sub.Operation))
			return nil, h.fail("audit resubmission", err)
		}
	}
	nid, err := parseUUID(newID)
	if err != nil {
		return nil, h.fail("resubmit request", err)
	}
	out, err := h.requestDetail(ctx, d.tid, d.v, nid)
	if err != nil {
		return nil, err
	}
	return api.ResubmitRequest202{Body: out, Location: "/api/v1/workflow/requests/" + newID}, nil
}

func noRequestReason(s operation.OperationState) string {
	if s == operation.OpNoChange {
		return reasonNoChange
	}
	return reasonNoWorkflow
}

func noRequestProblem(s operation.OperationState) *apitypes.Problem {
	if s == operation.OpNoChange {
		return coded(apitypes.Conflict("the change is already in place; there is nothing to resubmit"), apitypes.InPath, "", reasonNoChange)
	}
	return coded(apitypes.Conflict("no approval workflow covers this change now"), apitypes.InPath, "", reasonNoWorkflow)
}

// resubmitError maps what ResubmitDirectory refuses to the API's answer and records the refusal.
func (h *Handlers) resubmitError(ctx context.Context, d decider, src store.Request, err error) error {
	switch {
	case errors.Is(err, store.ErrDisabled):
		return coded(apitypes.NotFound("approval workflows are off"), apitypes.InPath, "", "feature_disabled")
	case errors.Is(err, store.ErrLiveChild):
		return h.refuseResubmit(ctx, d, src, reasonAlreadyResubmit, apitypes.Conflict("the request has already been resubmitted"))
	case errors.Is(err, operation.ErrResubmitRefused):
		return h.refuseResubmit(ctx, d, src, reasonNotSupported, coded(apitypes.Conflict("this request cannot be resubmitted by this version"), apitypes.InPath, "", reasonNotSupported))
	case errors.Is(err, operation.ErrLinkedTooLarge):
		return h.refuseResubmit(ctx, d, src, reasonTooLarge, coded(apitypes.Conflict("the change is too large to resubmit; submit it again"), apitypes.InPath, "", reasonTooLarge))
	case errors.Is(err, operation.ErrDenied):
		return h.refuseResubmit(ctx, d, src, "denied", apitypes.Forbidden("you may no longer make this change"))
	case errors.Is(err, operation.ErrNotFound):
		return noSuchRequest()
	}
	return h.fail("resubmit request", err)
}

// refuseResubmit records the refusal as Denied and returns problem; if the record fails, that is the error.
func (h *Handlers) refuseResubmit(ctx context.Context, d decider, src store.Request, reason string, problem *apitypes.Problem) error {
	if err := h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
		return h.auditResubmit(ctx, tx, d, src.ID, "", src.OperationID, 0, audit.Denied, reason)
	}); err != nil {
		return h.fail("audit refused resubmission", err)
	}
	return problem
}

// dropOperation cancels an operation that has no Request, so nothing of it can run.
func (h *Handlers) dropOperation(ctx context.Context, d decider, op step.OperationID) {
	if _, err := h.Runner.Cancel(ctx, d.tid, humanChain(d.v.Principal), string(op)); err != nil {
		_ = h.fail("cancel operation without a request", err)
	}
}

// abandon cancels a held resubmission and records its Request cancelled, in one transaction.
func (h *Handlers) abandon(ctx context.Context, d decider, request, op string) {
	err := h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
		if err := h.Kernel.CancelHeldTx(ctx, tx, d.tid, humanChain(d.v.Principal), op); err != nil {
			return err
		}
		id, err := parseUUID(request)
		if err != nil {
			return err
		}
		cur, err := party(ctx, tx, d.v, id)
		if err != nil {
			return err
		}
		return store.MoveTo(ctx, tx, d.tid.String(), store.Move{ID: cur.ID, Version: cur.Version, To: requests.StateCancelled, Stage: cur.Stage})
	})
	if err != nil {
		_ = h.fail("withdraw unaudited resubmission", err)
	}
}

func (h *Handlers) auditResubmit(ctx context.Context, tx dbstore.Tx, d decider, source, created, op string, items int, o audit.Outcome, reason string) error {
	details := []chain.Detail{{Key: "items", Value: strconv.Itoa(items)}, {Key: "operation", Value: op}, {Key: "previous_request", Value: source}}
	target := source
	if created != "" {
		target = created
	}
	return h.Audit.Append(ctx, tx, audit.Event{ID: rand.Text(), At: time.Now().UTC(), Kind: kindResubmitted,
		Actor:  authority.Chain{Requester: humanChain(d.v.Principal).Requester},
		Target: authority.TargetRef{GUID: target, Class: "workflow_request"}, Component: "workflow", Outcome: o, Reason: reason,
		Details: details})
}
