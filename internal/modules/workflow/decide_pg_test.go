package workflow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/alerts"
	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/closer"
	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// fakeKernel stands in for the runner: the real one refuses every approval until a Provenance exists.
type fakeKernel struct {
	check, approve, reject error
	released               [][]operation.BasisDecision
	rejected               int
	after                  operation.OperationState // what a release leaves; "" is queued
	status                 operation.Status
	resume                 error // what resuming an earlier release answers
	resumed                int
	plan                   string // the operation's plan hash now; "" matches any
	stepUp, fresh          bool   // the operation needs a step-up; the session has one
	kinds                  []operation.DeciderKind
	onReject               func() // runs after the kernel rejected, before the caller records it
	cancelled              int
	expired                []operation.Expiry
	expire                 error
	log                    syncLog
}

func (k *fakeKernel) CancelHeldTx(context.Context, dbstore.Tx, tenant.ID, authority.Chain, string) error {
	switch k.status.State {
	case operation.OpCancelled:
		return nil
	case operation.OpAwaitingApproval:
		k.cancelled++
		return nil
	}
	return operation.ErrConflict
}

func (k *fakeKernel) ExpireRequestTx(_ context.Context, _ dbstore.Tx, _ tenant.ID, e operation.Expiry) error {
	if k.expire == nil {
		k.expired = append(k.expired, e)
	}
	return k.expire
}

// CheckDecider asks a fresh step-up of an approval only, as the kernel does.
func (k *fakeKernel) CheckDecider(_ context.Context, _ tenant.ID, _ string, ap operation.Approval, kind operation.DeciderKind) error {
	if k.check == nil && k.stepUp && kind == operation.DeciderApproval && !ap.FreshStepUp {
		return operation.ErrStepUpRequired
	}
	return k.check
}

func (k *fakeKernel) CheckDecision(ctx context.Context, t tenant.ID, op string, ap operation.Approval, kind operation.DeciderKind) error {
	k.kinds = append(k.kinds, kind)
	return k.CheckDecider(ctx, t, op, ap, kind)
}

func (k *fakeKernel) ApproveRequest(_ context.Context, _ tenant.ID, _, _, _ string, ds []operation.BasisDecision) (operation.Submission, error) {
	if k.approve != nil {
		return operation.Submission{}, k.approve
	}
	if k.stepUp && !ds[len(ds)-1].Approval.FreshStepUp {
		return operation.Submission{}, operation.ErrStepUpRequired
	}
	k.released = append(k.released, ds)
	return operation.Submission{State: cmp.Or(k.after, operation.OpQueued)}, nil
}

func (k *fakeKernel) RejectRequest(_ context.Context, _ tenant.ID, _, hash, _ string, _ operation.Approval) error {
	if k.plan != "" && hash != k.plan {
		return operation.ErrStalePlanHash
	}
	if k.reject == nil {
		k.rejected++
		if k.onReject != nil {
			k.onReject()
		}
	}
	return k.reject
}

func (k *fakeKernel) StatusOf(context.Context, tenant.ID, string) (operation.Status, error) {
	return k.status, nil
}

func (k *fakeKernel) ResumeRequest(context.Context, tenant.ID, string, string, string) (operation.Submission, error) {
	if k.resume != nil {
		return operation.Submission{}, k.resume
	}
	k.resumed++
	return operation.Submission{State: operation.OpQueued}, nil
}

type activeExcept []string

func (a activeExcept) Active(_ context.Context, _ dbstore.Tx, _ tenant.ID, account string) (bool, error) {
	return !slices.Contains(a, account), nil
}

// decideRig is the read rig with a server that decides, over one planned item and a one-stage definition.
func decideRig(t *testing.T, s *storetest.Server, k *fakeKernel, inactive activeExcept, quorum definitions.Quorum, assignees ...string) (*rig, *apihost.Server, string) {
	t.Helper()
	return stagedRig(t, s, k, inactive, approvalStage(quorum, assignees...))
}

func approvalStage(quorum definitions.Quorum, assignees ...string) definitions.Stage {
	st := definitions.Stage{Kind: definitions.StageApproval, Quorum: quorum}
	for _, a := range assignees {
		st.Assignees = append(st.Assignees, definitions.Assignee{Kind: definitions.AssigneeAccount, ID: a})
	}
	return st
}

// stagedRig is decideRig over the given stages; the Request starts on the first one.
func stagedRig(t *testing.T, s *storetest.Server, k *fakeKernel, inactive activeExcept, stages ...definitions.Stage) (*rig, *apihost.Server, string) {
	t.Helper()
	r := newRig(t, s)
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	h := &Handlers{DB: r.db, Authz: fakeAuthz{}, Kernel: k, Status: inactive, Audit: &k.log,
		FreshStepUp: func(context.Context, tenant.ID, string) (bool, error) { return k.fresh, nil },
		Pinned: func(context.Context, dbstore.Tx, string, string, int) (definitions.Published, error) {
			var def definitions.Published
			def.Stages = stages
			return def, nil
		}}
	build := func(tid tenant.ID) *apihost.Server {
		p := ports{tenant: tid.String()}
		srv, err := apihost.Build(doc, []apihost.TagHandlers{api.Bind(h)}, pol, apitest.Catalogue(doc),
			apihost.Ports{Authn: p, Authz: p, Limits: p, StepUp: p})
		if err != nil {
			t.Fatal(err)
		}
		return srv
	}
	srv := build(r.a)
	r.srvB = build(r.b) // tenant b decides too
	var first []string
	for _, a := range stages[0].Assignees {
		first = append(first, a.ID)
	}
	id := r.request(r.a, "test.decide", "normal", alice, first...)
	r.item(id, 0, "planned", authority.TargetRef{Class: "user", GUID: dave})
	return r, srv, id
}

func (r *rig) stateOf(id string) (s string) {
	r.t.Helper()
	r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
		return tx.QueryRow(ctx, `SELECT state || ' ' || (SELECT count(*) FROM public.workflow_approval_decisions d WHERE d.request_id = r.id)
  FROM public.workflow_requests r WHERE r.id = $1::uuid`, id).Scan(&s)
	})
	return s
}

var planHash = fmt.Sprintf("%064x", 1)

func decide(srv *apihost.Server, user, id, verb, body string) (int, string) {
	w := send(srv, user, "POST", "/requests/"+id+"/"+verb, body, "Idempotency-Key", "key-0000001")
	return w.Code, w.Body.String()
}

var approveBody = `{"planHash":"` + planHash + `"}`

func TestApproveRefusedByTheKernelRecordsNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{check: operation.ErrSockPuppet}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 403 || !strings.Contains(body, "not_approver") {
			t.Errorf("approve: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 0" || len(k.released) != 0 {
			t.Errorf("state %q, released %d", got, len(k.released))
		}
		k.check = nil
		if code, body := decide(srv, eve, id, "approve", approveBody); code != 404 {
			t.Errorf("non-party: %d %s", code, body)
		}
		if code, body := decide(srv, alice, id, "approve", approveBody); code != 403 || !strings.Contains(body, "self_approval") {
			t.Errorf("requester: %d %s", code, body)
		}
		stale := `{"planHash":"` + fmt.Sprintf("%064x", 2) + `"}`
		if code, body := decide(srv, bob, id, "approve", stale); code != 409 || !strings.Contains(body, "plan_changed") {
			t.Errorf("stale plan: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 0" {
			t.Errorf("state %q", got)
		}
	})
}

func TestApproveRetriesARefusedRelease(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{approve: operation.ErrNotApprover}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 403 {
			t.Errorf("refused release: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 1" {
			t.Errorf("after refusal: %q", got)
		}
		k.approve = nil
		for range 2 { // the retry, then a replay
			if code, body := decide(srv, bob, id, "approve", approveBody); code != 200 {
				t.Errorf("approve: %d %s", code, body)
			}
		}
		if got := r.stateOf(id); got != "approved 1" {
			t.Errorf("after release: %q", got)
		}
		if len(k.released) != 1 || len(k.released[0]) != 1 || !slices.Equal(k.released[0][0].Coverage, []string{dave}) {
			t.Errorf("released: %+v", k.released)
		}
	})
}

func TestApproveCountsOnlyActiveApprovers(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{}
		r, srv, id := decideRig(t, s, k, activeExcept{carol}, definitions.QuorumAll, carol, bob)
		for _, u := range []string{carol, bob} {
			if code, body := decide(srv, u, id, "approve", approveBody); code != 200 {
				t.Errorf("%s: %d %s", u, code, body)
			}
		}
		if got := r.stateOf(id); got != "in_approval 2" || len(k.released) != 0 {
			t.Errorf("state %q, released %d: an inactive approver counted", got, len(k.released))
		}
	})
}

func TestApproveWaitsForAllAndReleasesOnTheLast(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAll, bob, carol)
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 200 || len(k.released) != 0 {
			t.Errorf("first: %d %s", code, body)
		}
		if code, body := decide(srv, carol, id, "approve", approveBody); code != 200 {
			t.Errorf("second: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "approved 2" || len(k.released) != 1 || len(k.released[0]) != 2 ||
			string(k.released[0][1].Approval.Principal.ID) != carol {
			t.Errorf("state %q, released %+v", got, k.released)
		}
	})
}

func TestRejectAsksTheKernelBeforeRecording(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{reject: operation.ErrNotApprover}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		body := `{"planHash":"` + planHash + `","reason":"no thanks"}`
		if code, b := decide(srv, bob, id, "reject", `{"planHash":"`+planHash+`","reason":"   "}`); code != 400 {
			t.Errorf("blank reason: %d %s", code, b)
		}
		if code, b := decide(srv, bob, id, "reject", body); code != 403 || !strings.Contains(b, "not_approver") {
			t.Errorf("refused reject: %d %s", code, b)
		}
		if got := r.stateOf(id); got != "in_approval 0" {
			t.Errorf("after refusal: %q", got)
		}
		k.reject = nil
		for range 2 { // the reject, then a replay
			if code, b := decide(srv, bob, id, "reject", body); code != 200 {
				t.Errorf("reject: %d %s", code, b)
			}
		}
		if got := r.stateOf(id); got != "rejected 1" || k.rejected != 1 {
			t.Errorf("state %q, kernel rejects %d", got, k.rejected)
		}
	})
}

func TestCanDecideFollowsTheAssigneeAndTheKernel(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{}
		_, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		can := func(user string) bool {
			return strings.Contains(send(srv, user, "GET", "/requests/"+id, "").Body.String(), `"canDecide":true`)
		}
		if !can(bob) || can(alice) {
			t.Errorf("assignee %v, requester %v", can(bob), can(alice))
		}
		k.check = operation.ErrSockPuppet
		if can(bob) {
			t.Error("canDecide with a kernel refusal")
		}
	})
}

func TestOnePersonDoesNotDecideTwoStages(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{}
		r, srv, id := stagedRig(t, s, k, nil, approvalStage(definitions.QuorumAny, bob), approvalStage(definitions.QuorumAny, bob, carol))
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 200 {
			t.Fatalf("stage 1: %d %s", code, body)
		}
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 409 { // the double click
			t.Errorf("stage 2 by the same person: %d %s", code, body)
		}
		if code, body := decide(srv, bob, id, "reject", `{"planHash":"`+planHash+`","reason":"no"}`); code != 409 || k.rejected != 0 {
			t.Errorf("stage 2 reject by the same person: %d %s, kernel rejects %d", code, body, k.rejected)
		}
		if strings.Contains(send(srv, bob, "GET", "/requests/"+id, "").Body.String(), `"canDecide":true`) {
			t.Error("canDecide on a second stage")
		}
		if got := r.stateOf(id); got != "in_approval 1" || len(k.released) != 0 {
			t.Fatalf("state %q, released %d", got, len(k.released))
		}
		if code, body := decide(srv, carol, id, "approve", approveBody); code != 200 {
			t.Fatalf("stage 2: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "approved 2" || len(k.released) != 1 || len(k.released[0]) != 1 ||
			string(k.released[0][0].Approval.Principal.ID) != carol {
			t.Errorf("state %q, released %+v", got, k.released)
		}
	})
}

// A lapsed plan that is held again on release leaves the Request open to decide.
func TestApproveOfALapsedPlanDoesNotMarkApproved(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{after: operation.OpAwaitingApproval}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 409 || !strings.Contains(body, "plan_changed") {
			t.Errorf("approve: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 1" {
			t.Errorf("state %q", got)
		}
	})
}

// The kernel rejected and recording failed: the same call again records the rejection.
func TestRejectRecordsAfterAnEarlierFailure(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{reject: operation.ErrNotAwaiting}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		body := `{"planHash":"` + planHash + `","reason":"no thanks"}`
		k.status = operation.Status{State: operation.OpQueued, PlanHash: planHash}
		if code, b := decide(srv, bob, id, "reject", body); code != 409 {
			t.Errorf("released operation: %d %s", code, b)
		}
		k.status.State = operation.OpRejected
		if code, b := decide(srv, bob, id, "reject", body); code != 200 {
			t.Errorf("retry: %d %s", code, b)
		}
		if got := r.stateOf(id); got != "rejected 1" {
			t.Errorf("state %q", got)
		}
	})
}

// The completion consumer and the handler's record may run in either order: the decision and its reason
// are kept, and the Request ends rejected.
func TestRejectIsRecordedInEitherOrderWithTheConsumer(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		for _, consumerFirst := range []bool{true, false} {
			k := &fakeKernel{status: operation.Status{State: operation.OpRejected, PlanHash: planHash}}
			r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
			consume := func() {
				c := &closer.Consumer{DB: r.db, Events: noEvents{}, Status: k, Alerts: alerts.Raiser{}, Audit: &syncLog{}}
				if err := c.Run(context.Background(), r.a); err != nil {
					t.Error(err)
				}
			}
			if consumerFirst {
				k.onReject = consume
			}
			if code, b := decide(srv, bob, id, "reject", `{"planHash":"`+planHash+`","reason":"no thanks"}`); code != 200 || !strings.Contains(b, "no thanks") {
				t.Errorf("consumer first %v: %d %s", consumerFirst, code, b)
			}
			consume()
			if got := r.stateOf(id); got != "rejected 1" {
				t.Errorf("consumer first %v: state %q", consumerFirst, got)
			}
		}
	})
}

// A Request the consumer had already closed before the call takes no new decision.
func TestRejectOfAnAlreadyRejectedRequestRecordsNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{status: operation.Status{State: operation.OpRejected, PlanHash: planHash}}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		c := &closer.Consumer{DB: r.db, Events: noEvents{}, Status: k, Alerts: alerts.Raiser{}, Audit: &syncLog{}}
		if err := c.Run(context.Background(), r.a); err != nil {
			t.Fatal(err)
		}
		if code, b := decide(srv, bob, id, "reject", `{"planHash":"`+planHash+`","reason":"no"}`); code != 409 {
			t.Errorf("reject: %d %s", code, b)
		}
		if got := r.stateOf(id); got != "rejected 0" || k.rejected != 0 {
			t.Errorf("state %q, kernel rejects %d", got, k.rejected)
		}
	})
}

type noEvents struct{}

func (noEvents) ReadAfter(context.Context, dbstore.Tx, tenant.ID, uint64, int) ([]chain.Envelope, uint64, error) {
	return nil, 0, nil
}

// The kernel released and then failed: the same call again finishes it instead of answering 409.
func TestApproveRetriesAHalfDoneRelease(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{approve: errors.New("queue unavailable")}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 500 {
			t.Errorf("failed release: %d %s", code, body)
		}
		k.approve = operation.ErrNotAwaiting
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 200 || k.resumed != 1 {
			t.Errorf("retry: %d %s, resumed %d", code, body, k.resumed)
		}
		if got := r.stateOf(id); got != "approved 1" {
			t.Errorf("state %q", got)
		}
	})
}

// The operation was planned again after the Request was read: the unread plan is not rejected.
func TestRejectRefusesAPlanMadeSince(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{plan: fmt.Sprintf("%064x", 2)}
		r, srv, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		code, body := decide(srv, bob, id, "reject", `{"planHash":"`+planHash+`","reason":"no"}`)
		if code != 409 || !strings.Contains(body, "plan_changed") || k.rejected != 0 {
			t.Errorf("reject: %d %s, kernel rejects %d", code, body, k.rejected)
		}
		if got := r.stateOf(id); got != "in_approval 0" {
			t.Errorf("state %q", got)
		}
	})
}

func TestReviewNeedsNoStepUpAndApprovalDoes(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{stepUp: true}
		review := approvalStage(definitions.QuorumAny, bob)
		review.Kind = definitions.StageReview
		r, srv, id := stagedRig(t, s, k, nil, review, approvalStage(definitions.QuorumAny, carol))
		r.exec(r.a, `UPDATE public.workflow_requests SET state = 'in_review' WHERE id = $1::uuid`, id)
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 200 {
			t.Fatalf("review: %d %s", code, body)
		}
		if code, body := decide(srv, carol, id, "approve", approveBody); code != 403 || !strings.Contains(body, "step_up_required") {
			t.Errorf("approve without step-up: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 1" || len(k.released) != 0 {
			t.Errorf("state %q, released %d", got, len(k.released))
		}
		k.fresh = true
		if code, body := decide(srv, carol, id, "approve", approveBody); code != 200 {
			t.Errorf("approve: %d %s", code, body)
		}
		want := []operation.DeciderKind{operation.DeciderReview, operation.DeciderApproval, operation.DeciderApproval}
		if got := r.stateOf(id); got != "approved 2" || !slices.Equal(k.kinds, want) {
			t.Errorf("state %q, kinds %v", got, k.kinds)
		}
	})
}

func TestAnotherTenantDecidesNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{}
		r, _, id := decideRig(t, s, k, nil, definitions.QuorumAny, bob)
		if code, body := decide(r.srvB, bob, id, "approve", approveBody); code != 404 {
			t.Errorf("approve: %d %s", code, body)
		}
		if code, body := decide(r.srvB, bob, id, "reject", `{"planHash":"`+planHash+`","reason":"no"}`); code != 404 {
			t.Errorf("reject: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 0" || len(k.released) != 0 || k.rejected != 0 {
			t.Errorf("state %q, released %d, rejected %d", got, len(k.released), k.rejected)
		}
	})
}

func TestADisabledApproverDoesNotRelease(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		k := &fakeKernel{}
		r, srv, id := decideRig(t, s, k, activeExcept{bob}, definitions.QuorumAny, bob, carol)
		if code, body := decide(srv, bob, id, "approve", approveBody); code != 200 {
			t.Errorf("disabled: %d %s", code, body)
		}
		if got := r.stateOf(id); got != "in_approval 1" || len(k.released) != 0 {
			t.Fatalf("state %q, released %d", got, len(k.released))
		}
		if code, body := decide(srv, carol, id, "approve", approveBody); code != 200 {
			t.Errorf("active: %d %s", code, body)
		}
		if len(k.released) != 1 || len(k.released[0]) != 1 || string(k.released[0][0].Approval.Principal.ID) != carol {
			t.Errorf("released %+v", k.released)
		}
	})
}
