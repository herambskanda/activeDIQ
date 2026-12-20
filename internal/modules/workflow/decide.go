package workflow

// Approve and reject (ADR-0005 amendment M2d-F1, K3 and K4). Both fail closed: what the kernel cannot
// check, or this module cannot evaluate, releases nothing.
//
// Approve: the kernel's approver check, then the decision is recorded, then (once the last stage has its
// quorum) the kernel releases the operation. The decision is committed before the release, so a release
// the kernel refuses leaves it recorded, and the same call again retries the release.
//
// Reject: the Request's assignee and plan hash are checked, the kernel rejects the operation, and only
// then is the rejection recorded, whether or not the completion consumer has moved the Request by then.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/approvers"
	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/modules/workflow/defstore"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Kernel is what a decision needs of the operation runner.
type Kernel interface {
	CheckDecider(ctx context.Context, t tenant.ID, opID string, ap operation.Approval, kind operation.DeciderKind) error
	CheckDecision(ctx context.Context, t tenant.ID, opID string, ap operation.Approval, kind operation.DeciderKind) error
	ApproveRequest(ctx context.Context, t tenant.ID, opID, planHash, requestRef string, decisions []operation.BasisDecision) (operation.Submission, error)
	ResumeRequest(ctx context.Context, t tenant.ID, opID, planHash, requestRef string) (operation.Submission, error)
	RejectRequest(ctx context.Context, t tenant.ID, opID, planHash, requestRef string, ap operation.Approval) error
	StatusOf(ctx context.Context, t tenant.ID, opID string) (operation.Status, error)
	CancelHeldTx(ctx context.Context, tx dbstore.Tx, t tenant.ID, actor authority.Chain, opID string) error
	ExpireRequestTx(ctx context.Context, tx dbstore.Tx, t tenant.ID, e operation.Expiry) error
}

var _ Kernel = (*operation.Runner)(nil)

// decider is the signed-in account that is about to decide.
type decider struct {
	tid tenant.ID
	v   requests.Viewer
	p   apihost.Principal
}

func (h *Handlers) decider(ctx context.Context) (context.Context, decider, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, decider{}, err
	}
	if h.Kernel == nil {
		return nil, decider{}, noEngine()
	}
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok {
		return nil, decider{}, apitypes.Forbidden("")
	}
	// The kernel authorises the decider under the same tenant and authority factor as the route.
	actx := authority.WithAuthorityFactor(authority.WithTenant(ctx, tid.String()), p.AuthorityFactor)
	return actx, decider{tid: tid, v: v, p: p}, nil
}

// approval is the session facts of one console account as the kernel takes them.
func approval(account string, fresh bool) operation.Approval {
	return operation.Approval{Principal: humanChain(account).Requester, Interactive: true, FreshStepUp: fresh}
}

// position is a party's read of a Request before deciding it.
type position struct {
	req  store.Request
	mine requests.Decision // the viewer's decision on this stage, plan and plan revision; "" for none
	// elsewhere says the viewer approved or passed another stage, so may not decide this one (FR-05).
	elsewhere bool
}

// open reads the Request as a party and refuses a plan hash other than the stored one.
func (h *Handlers) open(ctx context.Context, d decider, id apitypes.UUID, planHash string) (position, error) {
	var out position
	err := h.read(ctx, d.tid, "read request to decide", func(ctx context.Context, tx dbstore.Tx) (err error) {
		if out.req, err = party(ctx, tx, d.v, id); err != nil {
			return err
		}
		if planHash == "" || planHash != out.req.PlanHash {
			return planChanged()
		}
		if out.mine, err = ownDecision(ctx, tx, d, out.req); err != nil {
			return err
		}
		out.elsewhere, err = store.DecidedOtherStage(ctx, tx, d.tid.String(), out.req.ID, d.v.Principal)
		return err
	})
	return out, err
}

func ownDecision(ctx context.Context, tx dbstore.Tx, d decider, r store.Request) (requests.Decision, error) {
	ds, err := store.StageDecisions(ctx, tx, d.tid.String(), r.ID, r.Stage, r.PlanHash)
	if err != nil {
		return "", err
	}
	for _, x := range ds {
		if x.Decider == d.v.Principal {
			return x.Decision, nil
		}
	}
	return "", nil
}

// mayDecide is the Request's half of the decider rules.
func mayDecide(d decider, r store.Request) error {
	switch {
	case !r.State.Awaiting():
		return decisionProblem(store.ErrNotOpen)
	case r.RequesterID == d.v.Principal:
		return decisionProblem(store.ErrSelfDecision)
	case !slices.Contains(r.CurrentAssignees, d.v.Principal):
		return decisionProblem(store.ErrNotAssignee)
	}
	return nil
}

// stageKind is what deciding a Request in this state is: a review passes, anything else approves.
func stageKind(s requests.State) (operation.DeciderKind, requests.Decision) {
	if s == requests.StateInReview {
		return operation.DeciderReview, requests.DecisionPass
	}
	return operation.DeciderApproval, requests.DecisionApprove
}

// ApproveRequest implements api.Handlers.
func (h *Handlers) ApproveRequest(ctx context.Context, in api.ApproveRequestInput) (api.ApproveRequestOutput, error) {
	ctx, d, err := h.decider(ctx)
	if err != nil {
		return nil, err
	}
	hash := in.Body.PlanHash
	pos, err := h.open(ctx, d, in.RequestID, hash)
	if err != nil {
		return nil, err
	}
	// A repeat of a decision that already took the Request past its decisions answers as it stands.
	if (pos.mine == requests.DecisionApprove || pos.mine == requests.DecisionPass) &&
		!pos.req.State.Awaiting() && pos.req.State != requests.StateRejected {
		return h.approved(ctx, d, in.RequestID)
	}
	if err := mayDecide(d, pos.req); err != nil {
		return nil, err
	}
	if pos.req.State == requests.StateAwaitingRun {
		return nil, noEngine() // running an approved Request is not built
	}
	kind, decision := stageKind(pos.req.State)
	// A double-clicked approval must not count for the stage it just opened.
	if pos.elsewhere || (pos.mine != "" && pos.mine != decision) {
		return nil, decisionProblem(store.ErrAlreadyDecided)
	}
	fresh := false
	if h.FreshStepUp != nil && d.p.SessionID != "" {
		if fresh, err = h.FreshStepUp(ctx, d.tid, d.p.SessionID); err != nil {
			return nil, h.fail("check step-up", err)
		}
	}
	if err := h.Kernel.CheckDecision(ctx, d.tid, pos.req.OperationID, approval(d.v.Principal, fresh), kind); err != nil {
		return nil, h.fail("check decision", decisionProblem(err))
	}
	var comment string
	if in.Body.Comment != nil {
		comment = *in.Body.Comment
	}
	var release []operation.BasisDecision
	var req store.Request
	err = h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
		release = nil
		var stage []store.Decision
		if pos.mine == "" {
			rec, err := store.Decide(ctx, tx, d.v, store.NewDecision{ID: newID(), RequestID: pos.req.ID, Decision: decision,
				PlanHash: hash, Reason: comment})
			if err != nil {
				return err
			}
			req, stage = rec.Request, rec.Stage
		} else {
			var err error
			if req, err = party(ctx, tx, d.v, in.RequestID); err != nil {
				return err
			}
			if stage, err = store.StageDecisions(ctx, tx, d.tid.String(), req.ID, req.Stage, hash); err != nil {
				return err
			}
		}
		var err error
		release, err = h.settle(ctx, tx, d, req, stage, fresh)
		return err
	})
	if err != nil {
		return nil, h.fail("record decision", decisionProblem(err))
	}
	if release != nil {
		sub, err := h.Kernel.ApproveRequest(ctx, d.tid, req.OperationID, hash, req.ID, release)
		if errors.Is(err, operation.ErrNotAwaiting) {
			// An earlier call released it and failed before that was recorded here.
			sub, err = h.Kernel.ResumeRequest(ctx, d.tid, req.OperationID, hash, req.ID)
		}
		if err != nil {
			return nil, h.fail("release operation", decisionProblem(err))
		}
		// A lapsed plan is planned again before queueing, and may be held again: the gate has then taken
		// the Request back to its first stage, which must stay open to decide.
		if sub.State == operation.OpAwaitingApproval {
			return nil, planChanged()
		}
		if released(sub.State) {
			if err := h.markApproved(ctx, d, in.RequestID); err != nil {
				return nil, h.fail("mark approved", decisionProblem(err))
			}
		}
	}
	return h.approved(ctx, d, in.RequestID)
}

func (h *Handlers) approved(ctx context.Context, d decider, id apitypes.UUID) (api.ApproveRequestOutput, error) {
	out, err := h.requestDetail(ctx, d.tid, d.v, id)
	if err != nil {
		return nil, err
	}
	return api.ApproveRequest200{Body: out}, nil
}

// settle applies the current stage's quorum. Without it, nothing moves. With it, the Request goes to
// its next stage, or, on the last one, the decision set the kernel releases on is returned, the
// caller's last. Only accounts that are active now and still assigned count, and "all" means every
// current assignee: a disabled one blocks the stage, it does not lower the bar.
func (h *Handlers) settle(ctx context.Context, tx dbstore.Tx, d decider, req store.Request, stage []store.Decision, fresh bool) ([]operation.BasisDecision, error) {
	pinned := h.Pinned
	if pinned == nil {
		pinned = defstore.Pinned
	}
	def, err := pinned(ctx, tx, d.tid.String(), req.DefinitionID, req.DefinitionVersion)
	if err != nil {
		return nil, err
	}
	// An execute stage is not built, and only an approval stage may release.
	if !supportedStages(def.Stages) || def.Stages[len(def.Stages)-1].Kind != definitions.StageApproval ||
		req.Stage < 1 || req.Stage > len(def.Stages) ||
		slices.ContainsFunc(def.Stages, func(s definitions.Stage) bool { return s.Kind == definitions.StageExecute }) {
		return nil, noEngine()
	}
	_, want := stageKind(req.State)
	var who []string
	for _, x := range stage {
		if x.Decision == want && slices.Contains(req.CurrentAssignees, x.Decider) {
			who = append(who, x.Decider)
		}
	}
	counted, err := approvers.Counted(ctx, h.Status, tx, d.tid, who)
	if err != nil {
		return nil, err
	}
	met := len(counted) > 0
	if def.Stages[req.Stage-1].Quorum != definitions.QuorumAny {
		met = met && !slices.ContainsFunc(req.CurrentAssignees, func(a string) bool { return !slices.Contains(counted, a) })
	}
	if !met {
		return nil, nil
	}
	if req.Stage < len(def.Stages) {
		return nil, advance(ctx, tx, d.tid.String(), req, def)
	}
	if !slices.Contains(counted, d.v.Principal) {
		return nil, decisionProblem(operation.ErrNotApprover)
	}
	keys, err := coverage(ctx, tx, d.tid, req.OperationID)
	if err != nil {
		return nil, err
	}
	out := make([]operation.BasisDecision, 0, len(counted))
	for _, a := range counted {
		if a == d.v.Principal {
			continue
		}
		// A recorded approval passed CheckDecision, step-up included, for this plan revision.
		out = append(out, operation.BasisDecision{Approval: approval(a, true), PlanHash: req.PlanHash, Coverage: keys})
	}
	return append(out, operation.BasisDecision{Approval: approval(d.v.Principal, fresh), PlanHash: req.PlanHash, Coverage: keys}), nil
}

// advance takes a Request whose stage has its quorum to the next one.
func advance(ctx context.Context, tx dbstore.Tx, tid string, req store.Request, def definitions.Published) error {
	next := def
	next.Stages = def.Stages[req.Stage:]
	state, who, reasons, err := firstStageOf(next, req.RequesterID)
	if err != nil {
		return err
	}
	if err := store.MoveTo(ctx, tx, tid, store.Move{ID: req.ID, Version: req.Version, To: state, Stage: req.Stage + 1}); err != nil {
		return err
	}
	return store.SetAssignees(ctx, tx, tid, req.ID, req.Version+1, who, reasons)
}

// coverage is the coverage key of every item of the plan, as the kernel derives it (amendment M2c-F0
// A5): the first step's Subject when it has one, else the target GUID. The kernel compares it with its
// own and refuses a difference.
func coverage(ctx context.Context, tx dbstore.Tx, t tenant.ID, opID string) ([]string, error) {
	var out []string
	err := operation.WalkPlan(ctx, tx, t, opID, -1, func(row operation.PlanRow) bool {
		key := ""
		if len(row.Steps) > 0 {
			key = row.Steps[0].Subject.String()
		}
		if key == "" {
			key = row.Target.GUID
		}
		out = append(out, key)
		return true
	})
	return out, err
}

// released says the kernel let the operation go. Any other state ends it, and the completion consumer
// records that.
func released(s operation.OperationState) bool {
	switch s {
	case operation.OpApproved, operation.OpQueued, operation.OpRunning, operation.OpCancelling, operation.OpCancelled,
		operation.OpSucceeded, operation.OpPartiallySucceeded, operation.OpFailed, operation.OpNoChange:
		return true
	}
	return false
}

// markApproved records that the kernel released the operation. The completion consumer may have moved
// the Request on already; then there is nothing to do.
func (h *Handlers) markApproved(ctx context.Context, d decider, id apitypes.UUID) error {
	return h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
		r, err := party(ctx, tx, d.v, id)
		if err != nil || r.State != requests.StateInApproval {
			return err
		}
		return store.MoveTo(ctx, tx, d.tid.String(), store.Move{ID: r.ID, Version: r.Version, To: requests.StateApproved, Stage: r.Stage})
	})
}

// RejectRequest implements api.Handlers.
func (h *Handlers) RejectRequest(ctx context.Context, in api.RejectRequestInput) (api.RejectRequestOutput, error) {
	ctx, d, err := h.decider(ctx)
	if err != nil {
		return nil, err
	}
	hash := in.Body.PlanHash
	pos, err := h.open(ctx, d, in.RequestID, hash)
	if err != nil {
		return nil, err
	}
	if pos.mine != requests.DecisionReject || pos.req.State != requests.StateRejected {
		if err := mayDecide(d, pos.req); err != nil {
			return nil, err
		}
		if pos.mine != "" || pos.elsewhere {
			return nil, decisionProblem(store.ErrAlreadyDecided)
		}
		// Before the kernel is asked: a blank reason must not reject anything.
		if _, err := requests.NormaliseReason(requests.DecisionReject, in.Body.Reason); err != nil {
			return nil, decisionProblem(err)
		}
		if err := h.reject(ctx, d, pos.req, hash); err != nil {
			return nil, h.fail("reject operation", decisionProblem(err))
		}
		err = h.DB.WithTenant(ctx, d.tid, func(ctx context.Context, tx dbstore.Tx) error {
			rec, err := store.Decide(ctx, tx, d.v, store.NewDecision{ID: newID(), RequestID: pos.req.ID,
				Decision: requests.DecisionReject, PlanHash: hash, Reason: in.Body.Reason, KernelRejected: true})
			if err != nil || rec.Request.State == requests.StateRejected { // the completion consumer moved it first
				return err
			}
			return store.MoveTo(ctx, tx, d.tid.String(), store.Move{ID: rec.Request.ID, Version: rec.Request.Version,
				To: requests.StateRejected, Stage: rec.Request.Stage})
		})
		if err != nil {
			return nil, h.fail("record rejection", decisionProblem(err))
		}
	}
	out, err := h.requestDetail(ctx, d.tid, d.v, in.RequestID)
	if err != nil {
		return nil, err
	}
	return api.RejectRequest200{Body: out}, nil
}

// reject asks the kernel to reject the operation. An operation already rejected, on the plan the decider
// read, is what an earlier call leaves when recording failed: the decider is checked again and the
// rejection can then be recorded.
func (h *Handlers) reject(ctx context.Context, d decider, r store.Request, planHash string) error {
	ap := approval(d.v.Principal, false)
	err := h.Kernel.RejectRequest(ctx, d.tid, r.OperationID, planHash, r.ID, ap)
	if !errors.Is(err, operation.ErrNotAwaiting) {
		return err
	}
	st, serr := h.Kernel.StatusOf(ctx, d.tid, r.OperationID)
	switch {
	case serr != nil:
		return serr
	case st.State != operation.OpRejected || st.PlanHash != planHash:
		return err
	}
	return h.Kernel.CheckDecision(ctx, d.tid, r.OperationID, ap, operation.DeciderReject)
}

// markDecidable sets canWithdraw, and canDecide from the Request and the kernel's quiet approver check. A step-up is
// asked for when deciding, so it does not hide the control here.
func (h *Handlers) markDecidable(ctx context.Context, tid tenant.ID, v requests.Viewer, rs []store.Request, out []api.RequestSummary) error {
	if h.Kernel == nil {
		return nil
	}
	d := decider{tid: tid, v: v}
	for i, r := range rs {
		out[i].CanWithdraw = h.Audit != nil && withdrawable(v, r)
		out[i].CanResubmit = h.offered(ctx, resubmitting, tid, v, r)
		out[i].CanRetryFailedItems = h.offered(ctx, retrying, tid, v, r)
		if r.State == requests.StateAwaitingRun || mayDecide(d, r) != nil {
			continue
		}
		var mine requests.Decision
		var elsewhere bool
		err := h.DB.WithTenant(ctx, tid, func(ctx context.Context, tx dbstore.Tx) (err error) {
			if mine, err = ownDecision(ctx, tx, d, r); err != nil {
				return err
			}
			elsewhere, err = store.DecidedOtherStage(ctx, tx, tid.String(), r.ID, v.Principal)
			return err
		})
		if err != nil {
			return h.fail("read decisions", err)
		}
		if mine != "" || elsewhere {
			continue
		}
		kind, _ := stageKind(r.State)
		// Any refusal, or a check that could not run, offers no control.
		out[i].CanDecide = h.Kernel.CheckDecider(ctx, tid, r.OperationID, approval(v.Principal, true), kind) == nil
	}
	return nil
}

func planChanged() *apitypes.Problem {
	return coded(apitypes.Conflict("the plan changed since it was read"), apitypes.InBody, "/planHash", "plan_changed")
}

// decisionProblem maps the store's and the kernel's refusals to the contract's answers. Anything it
// does not know is returned as it is, for fail to log and answer 500.
func decisionProblem(err error) error {
	refused := func(code string) error {
		return coded(apitypes.Forbidden("you cannot decide this request"), apitypes.InPath, "", code)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		return noSuchRequest()
	case errors.Is(err, store.ErrDisabled):
		return coded(apitypes.NotFound("approval workflows are off"), apitypes.InPath, "", "feature_disabled")
	case errors.Is(err, store.ErrPlanChanged), errors.Is(err, operation.ErrStalePlanHash), errors.Is(err, operation.ErrBasisPlanHash):
		return planChanged()
	case errors.Is(err, store.ErrNotOpen), errors.Is(err, store.ErrConflict), errors.Is(err, store.ErrAlreadyDecided),
		errors.Is(err, operation.ErrNotAwaiting), errors.Is(err, operation.ErrApprovalByRequest):
		return apitypes.Conflict("the request is not awaiting this decision; reload it")
	case errors.Is(err, store.ErrNotAssignee):
		return refused("assignee_changed")
	case errors.Is(err, store.ErrSelfDecision), errors.Is(err, operation.ErrSelfApproval):
		return refused("self_approval")
	case errors.Is(err, operation.ErrStepUpRequired):
		return refused("step_up_required")
	case errors.Is(err, operation.ErrNotHuman), errors.Is(err, operation.ErrSockPuppet), errors.Is(err, operation.ErrNotApprover):
		return refused("not_approver")
	case errors.Is(err, requests.ErrReasonRequired), errors.Is(err, requests.ErrReasonTooLong):
		return coded(apitypes.Validation("a reject needs a reason of 1 to 1000 characters"), apitypes.InBody, "/reason", "invalid_reason")
	}
	return err
}

// newID is a random (version 4) UUID.
func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails (crypto/rand)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
