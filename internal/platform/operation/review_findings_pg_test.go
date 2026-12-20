package operation

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type switchGate struct {
	route *Route
	held  *[]HeldOperation
	spent *[]int
}

func (switchGate) ID() GateID { return "test-switch" }

func (g switchGate) Route(context.Context, PlanSummary) (Route, error) { return *g.route, nil }

func (g switchGate) OnHeld(_ context.Context, _ store.Tx, op HeldOperation, _ string) error {
	*g.held = append(*g.held, op)
	return nil
}

func (g switchGate) OnSpent(_ context.Context, _ store.Tx, _ tenant.ID, _, _ string, revision int) error {
	*g.spent = append(*g.spent, revision)
	return nil
}

type unreadableStanding struct{}

func (unreadableStanding) Standing(context.Context, store.Tx, tenant.ID, StandingClaim) error {
	return ErrStandingUnavailable
}

func TestApprovalReviewFindings(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		hold := func(t *testing.T, o rigOpt) (*prig, Submission, switchGate) {
			g := switchGate{route: &Route{Kind: RouteHold, Ref: "REQ-1"}, held: &[]HeldOperation{}, spent: &[]int{}}
			o.gate = g
			p := newPRig(t, s, o)
			sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
			if err != nil || sub.State != OpAwaitingApproval {
				t.Fatalf("%+v %v", sub, err)
			}
			return p, sub, g
		}
		ok := Approval{Principal: bob, Interactive: true, FreshStepUp: true}
		t.Run("replan_gate_allow_changed_hash_stays_held", func(t *testing.T) {
			p, sub, g := hold(t, rigOpt{})
			p.exec(`UPDATE public.operations SET plan_valid_until = now() - interval '1 hour'`)
			p.dir.set("a", "drifted")
			*g.route = Route{Kind: RouteAllow}
			got, err := p.r.ApproveRequest(ctx, p.tn, string(sub.Operation), sub.PlanHash, "REQ-1", p.set(sub, ok))
			if err != nil || got.State != OpAwaitingApproval || got.Hold != HoldGate || got.PlanHash == sub.PlanHash {
				t.Fatalf("%+v %v", got, err)
			}
			if len(*g.held) != 2 || (*g.held)[1].PlanHash != got.PlanHash {
				t.Fatalf("gate told %+v", *g.held)
			}
		})
		t.Run("same-hash re-hold spends the approval and can be decided again", func(t *testing.T) {
			p, sub, g := hold(t, rigOpt{class: Irreversible})
			p.r.cfg.Settings = settingsFake{irreversible: true}
			p.exec(`UPDATE public.operations SET plan_valid_until = now() - interval '1 hour'`)
			id := string(sub.Operation)
			got, err := p.r.ApproveRequest(ctx, p.tn, id, sub.PlanHash, "REQ-1", p.set(sub, ok))
			if err != nil || got.State != OpAwaitingApproval || got.PlanHash != sub.PlanHash {
				t.Fatalf("%+v %v", got, err)
			}
			if n := p.owner(`SELECT count(*)::text FROM public.operations WHERE approved_by IS NOT NULL OR approved_plan_hash IS NOT NULL`)[0]; n != "0" {
				t.Fatal("the spent approval is still recorded")
			}
			if len(*g.spent) != 2 || (*g.spent)[1] <= (*g.spent)[0] {
				t.Fatalf("spent revisions %v", *g.spent)
			}
			got, err = p.r.ApproveRequest(ctx, p.tn, id, sub.PlanHash, "REQ-1", p.set(sub, ok))
			if err != nil || got.State != OpQueued {
				t.Fatalf("second decision: %+v %v", got, err)
			}
		})
		t.Run("a tied decider at a stage raises one alert", func(t *testing.T) {
			p, sub, _ := hold(t, rigOpt{})
			p.prov.tied[[2]authority.PrincipalID{bob.ID, alice.Requester.ID}] = true
			id := string(sub.Operation)
			if err := p.r.CheckDecider(ctx, p.tn, id, ok, DeciderApproval); !errors.Is(err, ErrSockPuppet) || len(p.alerts.reasons()) != 0 {
				t.Fatalf("eligibility: %v %v", err, p.alerts.reasons())
			}
			if err := p.r.CheckDecision(ctx, p.tn, id, ok, DeciderApproval); !errors.Is(err, ErrSockPuppet) {
				t.Fatalf("decision: %v", err)
			}
			if got := p.alerts.reasons(); !slices.Equal(got, []string{"sock_puppet_approval"}) {
				t.Fatalf("alerts %v", got)
			}
		})
		t.Run("an unreadable standing is not a lapsed approval", func(t *testing.T) {
			p, sub, _ := hold(t, rigOpt{})
			if _, err := p.r.ApproveRequest(ctx, p.tn, string(sub.Operation), sub.PlanHash, "REQ-1", p.set(sub, ok)); err != nil {
				t.Fatal(err)
			}
			p.r.cfg.Standing = unreadableStanding{}
			err := p.r.RunChunk(ctx, p.tn, p.r.txFor(p.tn), chunkArgs{Operation: string(sub.Operation)})
			if !errors.Is(err, ErrStandingUnavailable) {
				t.Fatalf("chunk: %v", err)
			}
			if n := p.owner(`SELECT count(*)::text FROM public.operation_steps WHERE state = 'failed'`)[0]; n != "0" {
				t.Fatal("the step was failed")
			}
		})
	})
}
