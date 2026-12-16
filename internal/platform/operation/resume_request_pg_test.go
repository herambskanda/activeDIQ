package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// A release that recorded the approval but could not queue is finished by ResumeRequest, only for the
// Request and plan that released it.
func TestResumeRequestQueuesAStrandedRelease(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		p := newPRig(t, s, rigOpt{gate: basisGate{holdGate: holdGate{route: Route{Kind: RouteHold, Ref: "REQ-1"}},
			admits: map[authority.PrincipalID]bool{bob.ID: true}}})
		sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
		if err != nil || sub.State != OpAwaitingApproval {
			t.Fatalf("%+v %v", sub, err)
		}
		op := string(sub.Operation)
		if _, err := p.r.ResumeRequest(ctx, p.tn, op, sub.PlanHash, "REQ-1"); !errors.Is(err, ErrNotAwaiting) {
			t.Fatalf("unapproved: %v", err)
		}
		jobs := p.r.cfg.Jobs
		p.r.cfg.Jobs = nil // the queue step fails
		set := p.set(sub, Approval{Principal: bob, Interactive: true})
		if _, err := p.r.ApproveRequest(ctx, p.tn, op, sub.PlanHash, "REQ-1", set); err == nil || p.opState(sub.Operation) != "approved" {
			t.Fatalf("want a stranded release, got %v", err)
		}
		p.r.cfg.Jobs = jobs
		if _, err := p.r.ResumeRequest(ctx, p.tn, op, sub.PlanHash, "REQ-2"); !errors.Is(err, ErrApprovalByRequest) {
			t.Fatalf("other request: %v", err)
		}
		if _, err := p.r.ResumeRequest(ctx, p.tn, op, "other", "REQ-1"); !errors.Is(err, ErrNotAwaiting) {
			t.Fatalf("other plan: %v", err)
		}
		for range 2 { // the resume, then a repeat
			if got, err := p.r.ResumeRequest(ctx, p.tn, op, sub.PlanHash, "REQ-1"); err != nil || got.State != OpQueued {
				t.Fatalf("resume: %+v %v", got, err)
			}
		}
	})
}

// RejectRequest refuses a plan other than the one the rejecter read.
func TestRejectRequestNeedsTheReadPlan(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		p := newPRig(t, s, rigOpt{gate: holdGate{route: Route{Kind: RouteHold, Ref: "REQ-1"}}})
		sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
		if err != nil || sub.State != OpAwaitingApproval {
			t.Fatalf("%+v %v", sub, err)
		}
		ap := Approval{Principal: bob, Interactive: true}
		for _, hash := range []string{"", "other"} {
			if err := p.r.RejectRequest(ctx, p.tn, string(sub.Operation), hash, "REQ-1", ap); !errors.Is(err, ErrStalePlanHash) {
				t.Fatalf("hash %q: %v", hash, err)
			}
		}
		if p.opState(sub.Operation) != "awaiting_approval" {
			t.Fatal("a refused rejection moved the operation")
		}
		if err := p.r.RejectRequest(ctx, p.tn, string(sub.Operation), sub.PlanHash, "REQ-1", ap); err != nil {
			t.Fatal(err)
		}
	})
}
