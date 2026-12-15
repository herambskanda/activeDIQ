package connections

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/modules/connections/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/opapi"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The routes of the managed roots (M2b-F11 S2b). The host asks a step-up on every connections.manage
// route, so the preview and undo routes need one too. The write checks it again itself, because
// SubmitStore takes the handler's word for it.

// managedRootsFields names the preview's diff fields as the API does; the audit keeps its own names.
var managedRootsFields = map[string]string{"connection_id": "connectionId", "managed_roots": "roots"}

// GetConnectionManagedRoots implements api.Handlers.
func (h *AttestHandlers) GetConnectionManagedRoots(ctx context.Context, in api.GetConnectionManagedRootsInput) (api.GetConnectionManagedRootsOutput, error) {
	tid, _, _, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	c, err := h.connectionOf(ctx, tid, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	v, err := h.viewManagedRoots(ctx, tid, c.ID, false)
	if err != nil {
		return nil, err
	}
	return api.GetConnectionManagedRoots200{Body: v}, nil
}

// SetConnectionManagedRoots implements api.Handlers. The roots are read from the directory here,
// outside any transaction, then the Action writes them (ADR-0005 rule 10). The operation ID comes from
// the Idempotency-Key, so a late repeat of an accepted request cannot write its old set again.
func (h *AttestHandlers) SetConnectionManagedRoots(ctx context.Context, in api.SetConnectionManagedRootsInput) (api.SetConnectionManagedRootsOutput, error) {
	tid, chain, sid, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	if h.Registry == nil || h.Runner == nil || h.StepUp == nil {
		return nil, h.fail("set managed roots", errors.New("registry, runner or step-up not wired"))
	}
	c, err := h.connectionOf(ctx, tid, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	// Before anything is read from the directory.
	if err := h.requireFresh(ctx, tid, sid); err != nil {
		return nil, err
	}
	op := step.OperationID(deriveID("managedroots", tid, chain.Requester.ID, string(c.ID), in.IdempotencyKey))
	if out, done, err := h.replayManagedRoots(ctx, tid, c.ID, op, in.Body); done {
		return out, err
	}
	req, pctx, err := h.managedRootsRequest(ctx, tid, chain, c, in.Body)
	if err != nil {
		return nil, err
	}
	// Again before the write: the window can lapse while the roots are read.
	if err := h.requireFresh(ctx, tid, sid); err != nil {
		return nil, err
	}
	req.Operation, req.FreshStepUp = op, true
	res, err := h.Runner.SubmitStore(pctx, req)
	if err != nil {
		// A concurrent request with the same key may have won: it is read from its operation.
		if out, done, rerr := h.replayManagedRoots(ctx, tid, c.ID, op, in.Body); done {
			return out, rerr
		}
		return nil, h.rootProblem("set managed roots", err)
	}
	if res.Held {
		ref, err := opapi.RefOf(res)
		if err != nil {
			return nil, err
		}
		return api.SetConnectionManagedRoots202{Body: ref, ActiveDiqOperationID: ref.ID.String()}, nil
	}
	started := !res.NoChange && h.verifyAfterRoots(ctx, tid, c.ID, chain)
	v, err := h.viewManagedRoots(ctx, tid, c.ID, started)
	if err != nil {
		return nil, err
	}
	return api.SetConnectionManagedRoots200{Body: v, ActiveDiqOperationID: string(res.Operation)}, nil
}

// requireFresh answers 401 step-up-required unless the session is inside the step-up window.
func (h *AttestHandlers) requireFresh(ctx context.Context, tid tenant.ID, sid string) error {
	fresh, err := h.StepUp.Fresh(ctx, tid, sid)
	if err != nil {
		return h.fail("step-up check", err)
	}
	if !fresh {
		return apitypes.StepUpRequired("")
	}
	return nil
}

// replayManagedRoots answers from the operation an earlier request with this key recorded, and writes
// nothing. A request that was refused recorded none, so it runs again.
func (h *AttestHandlers) replayManagedRoots(ctx context.Context, tid tenant.ID, id connection.ID, op step.OperationID, body api.ConnectionManagedRootsSet) (api.SetConnectionManagedRootsOutput, bool, error) {
	st, err := h.Runner.StatusOf(ctx, tid, string(op))
	if errors.Is(err, operation.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, h.fail("set managed roots", err)
	}
	var was ManagedRootsInput
	if err := jsonv2.Unmarshal(st.Input, &was); err != nil {
		return nil, true, h.fail("set managed roots", err)
	}
	before, err := connection.CanonRoots(was.Roots)
	if err != nil {
		return nil, true, h.fail("set managed roots", err)
	}
	now, err := connection.CanonRoots(rootGUIDs(body))
	if err != nil || !slices.Equal(before, now) {
		return nil, true, apitypes.IdempotencyKeyReuse("")
	}
	if st.State != operation.OpSucceeded && st.State != operation.OpNoChange {
		ref, err := opapi.RefOf(operation.Result{Operation: op, Action: UpdateManagedRootsActionID, State: st.State, Hold: st.Hold})
		if err != nil {
			return nil, true, err
		}
		return api.SetConnectionManagedRoots202{Body: ref, ActiveDiqOperationID: ref.ID.String()}, true, nil
	}
	v, err := h.viewManagedRoots(ctx, tid, id, false)
	if err != nil {
		return nil, true, err
	}
	return api.SetConnectionManagedRoots200{Body: v, ActiveDiqOperationID: string(op)}, true, nil
}

// PreviewSetConnectionManagedRoots implements api.Handlers. It reads every root as the write does and
// stores nothing.
func (h *AttestHandlers) PreviewSetConnectionManagedRoots(ctx context.Context, in api.PreviewSetConnectionManagedRootsInput) (api.PreviewSetConnectionManagedRootsOutput, error) {
	tid, chain, _, err := sessionRequest(ctx)
	if err != nil {
		return nil, err
	}
	if h.Registry == nil || h.Runner == nil {
		return nil, h.fail("preview managed roots", errors.New("registry or runner not wired"))
	}
	c, err := h.connectionOf(ctx, tid, in.ConnectionID)
	if err != nil {
		return nil, err
	}
	req, pctx, err := h.managedRootsRequest(ctx, tid, chain, c, in.Body)
	if err != nil {
		return nil, err
	}
	p, err := h.Runner.PreviewStore(pctx, req)
	if err != nil {
		return nil, h.rootProblem("preview managed roots", err)
	}
	body := opapi.PreviewOf(p)
	for i := range body.Steps {
		for j, ch := range body.Steps[i].Changes {
			if f, ok := managedRootsFields[ch.Field]; ok {
				body.Steps[i].Changes[j].Field = f
			}
		}
	}
	return api.PreviewSetConnectionManagedRoots200{Body: body}, nil
}

// PreviewUndoManagedRootsOperation implements api.Handlers. The change is irreversible: 409.
func (h *AttestHandlers) PreviewUndoManagedRootsOperation(ctx context.Context, in api.PreviewUndoManagedRootsOperationInput) (api.PreviewUndoManagedRootsOperationOutput, error) {
	p, err := h.rootsFamily().PreviewUndo(ctx, in.OperationID)
	if err != nil {
		return nil, err
	}
	return api.PreviewUndoManagedRootsOperation200{Body: p}, nil
}

// UndoManagedRootsOperation implements api.Handlers. The change is irreversible: 409.
func (h *AttestHandlers) UndoManagedRootsOperation(ctx context.Context, in api.UndoManagedRootsOperationInput) (api.UndoManagedRootsOperationOutput, error) {
	ref, err := h.rootsFamily().Undo(ctx, in.OperationID, in.Body)
	if err != nil {
		return nil, err
	}
	if ref.State == apitypes.OperationStateValue(operation.OpAwaitingApproval) {
		return api.UndoManagedRootsOperation202{Body: ref, ActiveDiqOperationID: ref.ID.String()}, nil
	}
	return api.UndoManagedRootsOperation200{Body: ref, ActiveDiqOperationID: ref.ID.String()}, nil
}

// rootsFamily is the undo pair of connections.managedroots.
func (h *AttestHandlers) rootsFamily() opapi.Family {
	return opapi.Family{Prefix: "connections.managedroots", Base: ManagePermission, Runner: h.Runner, Caller: h.freshCaller}
}

// freshCaller is opapi.Caller: the tenant, the chain and whether the session is inside the step-up window.
func (h *AttestHandlers) freshCaller(ctx context.Context) (tenant.ID, authority.Chain, bool, error) {
	tid, chain, sid, err := sessionRequest(ctx)
	if err != nil {
		return tid, chain, false, err
	}
	if h.StepUp == nil {
		return tid, chain, false, h.fail("step-up check", errors.New("step-up not wired"))
	}
	fresh, err := h.StepUp.Fresh(ctx, tid, sid)
	if err != nil {
		return tid, chain, false, h.fail("step-up check", err)
	}
	return tid, chain, fresh, nil
}

// managedRootsRequest builds the Action request and the context that carries the live root reads.
func (h *AttestHandlers) managedRootsRequest(ctx context.Context, tid tenant.ID, chain authority.Chain, c connection.Connection, body api.ConnectionManagedRootsSet) (operation.Request, context.Context, error) {
	roots := rootGUIDs(body)
	raw, err := jsonv2.Marshal(ManagedRootsInput{ConnectionID: string(c.ID), Roots: roots})
	if err != nil {
		return operation.Request{}, nil, h.fail("managed roots", err)
	}
	return operation.Request{Tenant: tid, Actor: chain, Action: UpdateManagedRootsActionID, Input: raw},
		ProbeRoots(ctx, h.Roots, tid, c, roots), nil
}

func rootGUIDs(body api.ConnectionManagedRootsSet) []string {
	roots := make([]string, 0, len(body.Roots))
	for _, r := range body.Roots {
		roots = append(roots, r.String())
	}
	return roots
}

// verifyAfterRoots starts the verification that follows a committed change. A failure does not undo
// the change: the write families read not_checked until a run completes.
func (h *AttestHandlers) verifyAfterRoots(ctx context.Context, tid tenant.ID, id connection.ID, actor authority.Chain) bool {
	svc := h.Lifecycle.Get()
	if svc == nil {
		h.log().Warn("connections: managed roots stored but not verified", "cause", "no_service")
		return false
	}
	if err := svc.VerifyAfterRootsChange(ctx, tid, id, actor); err != nil {
		h.log().Warn("connections: managed roots stored but not verified", "cause", client.CauseLabel(err))
		return false
	}
	return true
}

func (h *AttestHandlers) viewManagedRoots(ctx context.Context, tid tenant.ID, id connection.ID, started bool) (api.ConnectionManagedRoots, error) {
	m, err := h.Registry.ManagedRoots(ctx, tid, id)
	if err != nil {
		return api.ConnectionManagedRoots{}, h.rootProblem("read managed roots", err)
	}
	out := api.ConnectionManagedRoots{Roots: make([]apitypes.UUID, 0, len(m.Roots)), VerificationStarted: started}
	for _, g := range m.Roots {
		u, err := apitypes.ParseUUID(g)
		if err != nil {
			return api.ConnectionManagedRoots{}, h.fail("read managed roots", err)
		}
		out.Roots = append(out.Roots, u)
	}
	if m.ChangedAt != nil {
		t := apitypes.NewTimestamp(*m.ChangedAt)
		out.ChangedAt = &t
	}
	return out, nil
}

// rootProblem maps the Action's errors. It runs before opapi.Problem, which would answer a refusal
// with 403 and the others with 500. No root is echoed.
func (h *AttestHandlers) rootProblem(what string, err error) error {
	var pr *operation.PlanRefusal
	if errors.As(err, &pr) {
		switch pr.Code {
		case connection.ReasonRootNotFound:
			return apitypes.ManagedRootNotFound("")
		case connection.ReasonRootTier0:
			return apitypes.ManagedRootTier0("")
		case connection.ReasonRootClass:
			return apitypes.ManagedRootNotContainer("")
		}
		return h.fail(what, err)
	}
	switch {
	case errors.Is(err, ErrRootProbeFailed):
		h.log().Warn("connections: "+what+": a root could not be read", "cause", client.CauseLabel(err))
		return apitypes.ManagedRootsProbeUnavailable("")
	case errors.Is(err, operation.ErrStaleState):
		return apitypes.Conflict("the managed roots changed; read them again")
	case errors.Is(err, connection.ErrTooManyRoots):
		return apitypes.TooManyManagedRoots("")
	case errors.Is(err, connection.ErrRootsNotSettable):
		return apitypes.Conflict("this connection takes no managed roots")
	case errors.Is(err, connection.ErrNotFound):
		return apitypes.NotFound("")
	case errors.Is(err, connection.ErrInvalid):
		return apitypes.Validation("the managed roots were refused")
	}
	p := opapi.Problem(err)
	var problem *apitypes.Problem
	if errors.As(p, &problem) && problem.Status >= 500 {
		h.log().Error("connections: "+what+" failed", "err", err)
	}
	return p
}
