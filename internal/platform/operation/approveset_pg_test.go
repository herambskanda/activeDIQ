package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// set is a one-stage decision set: every approval covers the whole plan.
func (p *prig) set(sub Submission, approvals ...Approval) []BasisDecision {
	p.t.Helper()
	keys, err := p.r.loadCoverageKeys(context.Background(), p.tn, string(sub.Operation))
	if err != nil {
		p.t.Fatal(err)
	}
	var out []BasisDecision
	for _, a := range approvals {
		out = append(out, BasisDecision{Approval: a, PlanHash: sub.PlanHash, Coverage: keys})
	}
	return out
}

// basisGate is a gate that names a basis admitting only the listed principals.
type basisGate struct {
	holdGate
	admits map[authority.PrincipalID]bool
	broken bool
}

func (g basisGate) Basis(context.Context, tenant.ID, string) (ApproverBasis, error) {
	if g.broken {
		return nil, errors.New("basis down")
	}
	return g, nil
}

func (g basisGate) Authorise(_ context.Context, a Approval, _ []string) error {
	if !g.admits[a.Principal.ID] {
		return errors.New("not an assignee")
	}
	return nil
}

// K4: the basis releases a gate hold without operation.approve, and every way around it is refused.
func TestApproveRequestDecisionSet(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		carol := authority.Principal{ID: "carol", Kind: authority.Human}
		ok := Approval{Principal: bob, Interactive: true}
		hold := holdGate{route: Route{Kind: RouteHold, Ref: "REQ-1"}}
		held := func(t *testing.T, o rigOpt) (*prig, Submission) {
			t.Helper()
			p := newPRig(t, s, o)
			sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}, itemIn{GUID: "b", Want: "n"}))
			if err != nil || sub.State != OpAwaitingApproval {
				t.Fatalf("%+v %v", sub, err)
			}
			// Neither approver holds operation.approve from here on.
			p.r.cfg.Authz = &authzFake{deny: map[authority.PrincipalID]bool{bob.ID: true, carol.ID: true}}
			return p, sub
		}
		refused := func(t *testing.T, p *prig, sub Submission, set []BasisDecision, want error) {
			t.Helper()
			if _, err := p.r.ApproveRequest(ctx, p.tn, string(sub.Operation), sub.PlanHash, "REQ-1", set); !errors.Is(err, want) {
				t.Fatalf("err = %v, want %v", err, want)
			}
			if p.opState(sub.Operation) != "awaiting_approval" {
				t.Fatal("a refused approval moved the operation")
			}
		}

		p, sub := held(t, rigOpt{gate: basisGate{holdGate: hold, admits: map[authority.PrincipalID]bool{bob.ID: true}}})
		good := p.set(sub, ok)
		refused(t, p, sub, nil, ErrNotApprover)
		refused(t, p, sub, p.set(sub, Approval{Principal: carol, Interactive: true}), ErrNotApprover)
		refused(t, p, sub, p.set(sub, Approval{Principal: carol, Interactive: true}, ok), ErrNotApprover)
		refused(t, p, sub, p.set(sub, Approval{Principal: bob}), ErrNotHuman)
		refused(t, p, sub, p.set(sub, Approval{Principal: alice.Requester, Interactive: true}, ok), ErrSelfApproval)
		refused(t, p, sub, []BasisDecision{{Approval: ok, PlanHash: sub.PlanHash, Coverage: good[0].Coverage[:1]}}, ErrBasisCoverage)
		refused(t, p, sub, []BasisDecision{{Approval: ok, PlanHash: sub.PlanHash, Coverage: append([]string{"other"}, good[0].Coverage...)}}, ErrBasisCoverage)
		refused(t, p, sub, []BasisDecision{{Approval: ok, PlanHash: "other", Coverage: good[0].Coverage}}, ErrBasisPlanHash)
		if got, err := p.r.ApproveRequest(ctx, p.tn, string(sub.Operation), sub.PlanHash, "REQ-1", good); err != nil || got.State != OpQueued {
			t.Fatalf("basis approval: %+v %v", got, err)
		}

		// No basis, a failing basis, and a kernel hold each leave operation.approve required.
		p, sub = held(t, rigOpt{gate: hold})
		refused(t, p, sub, p.set(sub, ok), ErrNotApprover)
		p, sub = held(t, rigOpt{gate: basisGate{holdGate: hold, broken: true}})
		refused(t, p, sub, p.set(sub, ok), ErrNotApprover)
		p, sub = held(t, rigOpt{class: Irreversible, irrev: true, gate: basisGate{holdGate: hold, admits: map[authority.PrincipalID]bool{bob.ID: true}}})
		if sub.Hold == HoldGate {
			t.Fatalf("want a kernel hold, got %q", sub.Hold)
		}
		refused(t, p, sub, p.set(sub, Approval{Principal: bob, Interactive: true, FreshStepUp: true}), ErrNotApprover)
	})
}

func TestOutgrewBasis(t *testing.T) {
	for _, c := range []struct {
		was, now HoldReason
		want     bool
	}{{HoldGate, HoldNone, false}, {HoldGate, HoldITSMOrigin, false}, {HoldNone, HoldBlastRadius, false}, {HoldGate, HoldBlastRadius, true}} {
		if got := outgrewBasis(c.was, c.now); got != c.want {
			t.Errorf("%q to %q = %v", c.was, c.now, got)
		}
	}
}
