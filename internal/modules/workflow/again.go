package workflow

// Resubmit and retry-failed-items (FR-14, AC-23): one path with two parameters (again). A rejected or
// expired Request is resubmitted, or a closed partial or failed one is retried over its failed items, by
// its requester, as a new Request linked to it (previousRequestId). The stored input is replayed: the
// contract has no body, so nothing is edited. The new operation is planned afresh and held by the kernel
// (operation.HoldLinkedRequest), so it goes through approval again and can never run unapproved; a plan no
// published definition covers is refused, not allowed. The source Request is not changed.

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

var _ api.Handlers = (*Handlers)(nil)

// noEngine is the answer of every write that is not built. It reads and changes nothing.
func noEngine() error {
	return apitypes.NotImplemented("approval workflows cannot be changed by this version")
}

// Audit kinds of a resubmission and of a retry, done or refused (FR-26).
const (
	kindResubmitted audit.Kind = "workflow.request.resubmitted"
	kindRetried     audit.Kind = "workflow.request.retried"
)

// Reason codes of a refusal, recorded in the audit event. The two codes that name the call are in again.
const (
	reasonNotSupported = "not_supported"
	reasonNoWorkflow   = "no_workflow_covers"
	reasonNoChange     = "no_change"
	reasonTooLarge     = "too_large"
)

// again is what differs between a resubmission and a retry; everything else is one path.
type again struct {
	kind      audit.Kind
	notAllow  string // reason code: the source Request is not in a state the call accepts
	already   string // reason code: the source Request already has a live child
	noun      string // for messages: "resubmission" or "retry"
	verb      string // for messages: "resubmit" or "retry"
	past      string // for messages: "resubmitted" or "retried"
	allowed   func(requests.Snapshot, bool) error
	kernelCan func(*operation.Runner, context.Context, tenant.ID, authority.Chain, string) error
	submit    func(*operation.Runner, context.Context, tenant.ID, authority.Chain, string, string, string, bool, func(context.Context) error) (operation.Submission, error)
}

var (
	resubmitting = again{kind: kindResubmitted, notAllow: "not_resubmittable", already: "already_resubmitted", noun: "resubmission", verb: "resubmit", past: "resubmitted",
		allowed: requests.CanResubmit, kernelCan: (*operation.Runner).CanResubmit, submit: func(r *operation.Runner, ctx context.Context, t tenant.ID, c authority.Chain, op, ref, key string, fresh bool, admit func(context.Context) error) (operation.Submission, error) {
			return r.ResubmitDirectory(ctx, t, c, op, ref, key, fresh, admit)
		}}
	retrying = again{kind: kindRetried, notAllow: "not_retryable", already: "already_retried", noun: "retry", verb: "retry", past: "retried",
		allowed: requests.CanRetryFailedItems, kernelCan: (*operation.Runner).CanRetry, submit: func(r *operation.Runner, ctx context.Context, t tenant.ID, c authority.Chain, op, ref, key string, fresh bool, admit func(context.Context) error) (operation.Submission, error) {
			return r.RetryDirectory(ctx, t, c, op, ref, key, fresh, admit)
		}}
)

// offered says the viewer may be offered the call on r: the Request is theirs, in a state the call accepts,
// has no live child, and the kernel can replay its operation.
func (h *Handlers) offered(ctx context.Context, a again, tid tenant.ID, v requests.Viewer, r store.Request) bool {
	if h.Runner == nil || h.Audit == nil || r.RequesterID != v.Principal || a.allowed(r.Snapshot(), true) != nil {
		return false
	}
	if a.kernelCan(h.Runner, ctx, tid, humanChain(v.Principal), r.OperationID) != nil {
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
	body, loc, err := h.replay(ctx, resubmitting, in.RequestID, in.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	return api.ResubmitRequest202{Body: body, Location: loc}, nil
}

// RetryRequestFailedItems implements api.Handlers.
func (h *Handlers) RetryRequestFailedItems(ctx context.Context, in api.RetryRequestFailedItemsInput) (api.RetryRequestFailedItemsOutput, error) {
	body, loc, err := h.replay(ctx, retrying, in.RequestID, in.IdempotencyKey)
	if err != nil {
		return nil, err
	}
	return api.RetryRequestFailedItems202{Body: body, Location: loc}, nil
}

// replay runs the call a on the Request requestID and returns the new Request and its location.
func (h *Handlers) replay(ctx context.Context, a again, requestID apitypes.UUID, idempotencyKey string) (api.RequestDetail, string, error) {
	var none api.RequestDetail
	ctx, d, err := h.decider(ctx)
	if err != nil {
		return none, "", err
	}
	if h.Audit == nil || h.Runner == nil {
		return none, "", noEngine()
	}
	var src store.Request
	err = h.read(ctx, d.tid, "read request to replay", func(ctx context.Context, tx dbstore.Tx) (err error) {
		src, err = party(ctx, tx, d.v, requestID)
		return err
	})
	if err != nil {
		return none, "", err
	}
	// Only the requester replays: every other party, an admin too, is told there is no such request.
	if src.RequesterID != d.v.Principal {
		return none, "", noSuchRequest()
	}
	if err := a.allowed(src.Snapshot(), true); err != nil {
		return none, "", h.refuseAgain(ctx, a, d, src, a.notAllow, apitypes.Conflict("the request can no longer be "+a.past+"; reload it"))
	}
	fresh := false
	if h.FreshStepUp != nil {
		if fresh, err = h.FreshStepUp(ctx, d.tid, d.p.SessionID); err != nil {
			return none, "", h.fail("check step-up", err)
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
	sub, err := a.submit(h.Runner, ctx, d.tid, humanChain(d.v.Principal), src.OperationID, src.ID, idempotencyKey, fresh, admit)
	if err != nil {
		// An operation the kernel planned before the call failed (the Request could not be opened, the audit
		// could not be written) is cancelled so nothing of it can run.
		if sub.Operation != "" && sub.State != operation.OpRejected && sub.State != operation.OpNoChange {
			h.dropOperation(ctx, d, sub.Operation)
		}
		return none, "", h.againError(ctx, a, d, src, err)
	}
	var newID string
	err = h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) (err error) {
		newID, _, err = store.IDOfOperation(ctx, tx, d.tid.String(), string(sub.Operation))
		return err
	})
	if err != nil {
		return none, "", h.fail("read new request", err)
	}
	if newID == "" {
		// No Request was opened. Whatever the kernel left is never run: cancel it, then say why.
		if sub.State != operation.OpRejected && sub.State != operation.OpNoChange {
			h.dropOperation(ctx, d, sub.Operation)
		}
		return none, "", h.refuseAgain(ctx, a, d, src, noRequestReason(sub.State), noRequestProblem(a, sub.State))
	}
	if sub.Duplicate {
		// A repeat answers with the Request it made, unless that Request was since cancelled: then it is
		// not a live child and the caller must try again with a new key.
		var cancelled bool
		err := h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
			id, perr := parseUUID(newID)
			if perr != nil {
				return perr
			}
			cur, perr := party(ctx, tx, d.v, id)
			cancelled = perr == nil && cur.State == requests.StateCancelled
			return perr
		})
		if err != nil {
			return none, "", h.fail("read repeated request", err)
		}
		if cancelled {
			return none, "", h.refuseAgain(ctx, a, d, src, a.already, apitypes.Conflict("the earlier "+a.noun+" was cancelled; try again with a new Idempotency-Key"))
		}
	}
	nid, err := parseUUID(newID)
	if err != nil {
		return none, "", h.fail("replay request", err)
	}
	out, err := h.requestDetail(ctx, d.tid, d.v, nid)
	if err != nil {
		return none, "", err
	}
	return out, "/api/v1/workflow/requests/" + newID, nil
}

func noRequestReason(s operation.OperationState) string {
	if s == operation.OpNoChange {
		return reasonNoChange
	}
	return reasonNoWorkflow
}

func noRequestProblem(a again, s operation.OperationState) *apitypes.Problem {
	if s == operation.OpNoChange {
		return coded(apitypes.Conflict("the change is already in place; there is nothing to "+a.verb), apitypes.InPath, "", reasonNoChange)
	}
	return coded(apitypes.Conflict("no approval workflow covers this change now"), apitypes.InPath, "", reasonNoWorkflow)
}

// againError maps what the kernel refuses to the API's answer and records the refusal.
func (h *Handlers) againError(ctx context.Context, a again, d decider, src store.Request, err error) error {
	switch {
	case errors.Is(err, store.ErrDisabled):
		return h.refuseAgain(ctx, a, d, src, "feature_disabled", coded(apitypes.NotFound("approval workflows are off"), apitypes.InPath, "", "feature_disabled"))
	case errors.Is(err, store.ErrLiveChild):
		return h.refuseAgain(ctx, a, d, src, a.already, apitypes.Conflict("the request already has a live "+a.noun))
	case errors.Is(err, operation.ErrResubmitRefused):
		return h.refuseAgain(ctx, a, d, src, reasonNotSupported, coded(apitypes.Conflict("this request cannot be "+a.past+" by this version"), apitypes.InPath, "", reasonNotSupported))
	case errors.Is(err, operation.ErrLinkedTooLarge):
		return h.refuseAgain(ctx, a, d, src, reasonTooLarge, coded(apitypes.Conflict("the change is too large to "+a.verb+"; submit it again"), apitypes.InPath, "", reasonTooLarge))
	case errors.Is(err, operation.ErrDenied):
		return h.refuseAgain(ctx, a, d, src, "denied", apitypes.Forbidden("you may no longer make this change"))
	case errors.Is(err, operation.ErrNotFound):
		return noSuchRequest()
	}
	return h.fail(a.verb+" request", err)
}

// refuseAgain records the refusal as Denied and returns problem; if the record fails, that is the error.
func (h *Handlers) refuseAgain(ctx context.Context, a again, d decider, src store.Request, reason string, problem *apitypes.Problem) error {
	if err := h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
		return h.Audit.Append(ctx, tx, againEvent(a.kind, humanChain(d.v.Principal), src.ID, "", src.OperationID, 0, audit.Denied, reason))
	}); err != nil {
		return h.fail("audit refused "+a.noun, err)
	}
	return problem
}

// dropOperation cancels an operation that has no Request, so nothing of it can run.
func (h *Handlers) dropOperation(ctx context.Context, d decider, op step.OperationID) {
	if _, err := h.Runner.Cancel(ctx, d.tid, humanChain(d.v.Principal), string(op)); err != nil {
		_ = h.fail("cancel operation without a request", err)
	}
}

// againEvent is the audit event of a resubmission or retry, done (created is the new Request) or refused.
// Only the requester is recorded as the actor, so the gate and the handler write the same record.
func againEvent(kind audit.Kind, actor authority.Chain, source, created, op string, items int, o audit.Outcome, reason string) audit.Event {
	details := []chain.Detail{{Key: "items", Value: strconv.Itoa(items)}, {Key: "operation", Value: op}, {Key: "previous_request", Value: source}}
	target := source
	if created != "" {
		target = created
	}
	return audit.Event{ID: rand.Text(), At: time.Now().UTC(), Kind: kind,
		Actor:  authority.Chain{Requester: actor.Requester},
		Target: authority.TargetRef{GUID: target, Class: "workflow_request"}, Component: "workflow", Outcome: o, Reason: reason,
		Details: details}
}
