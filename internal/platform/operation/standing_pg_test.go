package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// Both mint paths: the queued chunk apply and the Store apply inside the approval.
func TestApproverGoneAtExecution(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		for name, lose := range map[string]func(p *prig){
			"disabled or deleted": func(p *prig) { p.gone.disable("bob") },
			"no account source":   func(p *prig) { p.r.cfg.Standing = nil },
		} {
			t.Run("queued write, "+name, func(t *testing.T) {
				p := newPRig(t, s, rigOpt{gate: holdGate{route: Route{Kind: RouteHold}}})
				sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
				if err != nil || sub.State != OpAwaitingApproval {
					t.Fatalf("%+v %v", sub, err)
				}
				got, err := p.r.Approve(ctx, p.tn, string(sub.Operation), sub.PlanHash, Approval{Principal: bob, Interactive: true})
				if err != nil || got.State != OpQueued {
					t.Fatalf("%+v %v", got, err)
				}
				lose(p)
				p.runChunks(sub.Operation)
				if row := p.stepRow(sub.Operation, 0); row != "failed|approval_lapsed|1|false" {
					t.Fatalf("step %q", row)
				}
				if st := p.opState(sub.Operation); st != string(OpFailed) {
					t.Fatalf("operation %q", st)
				}
			})
		}
		t.Run("store approval", func(t *testing.T) {
			rig := newSRig(t, s)
			rig.gate.set(holdGate{route: Route{Kind: RouteHold}})
			held, err := rig.r.SubmitStore(ctx, Request{Tenant: rig.tn, Actor: human("alice"), Action: "thing.item.set", Operation: newOpID(),
				Input: Input(`{"Name":"a","Value":"v"}`)})
			if err != nil || !held.Held {
				t.Fatalf("held: %+v %v", held, err)
			}
			rig.gate.set(PermissionOnly{})
			gone := &standingFake{}
			gone.disable("dave")
			rig.r.cfg.Standing = gone
			_, err = rig.r.ApproveStore(ctx, rig.tn, string(held.Operation), held.PlanHash, approver("dave"))
			if !errors.Is(err, ErrDenied) || !errors.Is(err, ErrApprovalLapsed) {
				t.Fatalf("lapsed approver: %v", err)
			}
			if got := rig.kv.get("a").val; got != "" {
				t.Fatalf("applied %q", got)
			}
			rig.r.cfg.Standing = &standingFake{}
			res, err := rig.r.ApproveStore(ctx, rig.tn, string(held.Operation), held.PlanHash, approver("dave"))
			if err != nil || res.State != OpSucceeded {
				t.Fatalf("active approver: %+v %v", res, err)
			}
		})
	})
}
