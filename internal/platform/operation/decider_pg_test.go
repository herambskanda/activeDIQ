package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// requestGate claims every hold as Request ref and records what OnHeld saw.
type requestGate struct {
	ref  string
	held *[]HeldOperation
	fail error
}

func (requestGate) ID() GateID { return "test-request" }

func (g requestGate) Route(context.Context, PlanSummary) (Route, error) {
	return Route{Kind: RouteHold, Ref: g.ref}, nil
}

func (g requestGate) OnHeld(_ context.Context, _ store.Tx, op HeldOperation, _ string) error {
	*g.held = append(*g.held, op)
	return g.fail
}

func TestOnHeldDeciderAndExpiry(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		var seen []HeldOperation
		rig := func(t *testing.T, g requestGate) (*prig, Submission, error) {
			g.held, g.ref = &seen, "REQ-1"
			p := newPRig(t, s, rigOpt{gate: g})
			sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
			return p, sub, err
		}
		t.Run("a failing OnHeld leaves nothing held", func(t *testing.T) {
			p, sub, err := rig(t, requestGate{fail: errors.New("no row")})
			if err == nil {
				t.Fatalf("submitted: %+v", sub)
			}
			if n := p.owner(`SELECT count(*)::text FROM public.operations WHERE state = 'awaiting_approval'`)[0]; n != "0" || p.events("operation.held") != 0 {
				t.Fatalf("held rows %s", n)
			}
		})
		t.Run("decider rules and expiry", func(t *testing.T) {
			seen = nil
			p, sub, err := rig(t, requestGate{})
			if err != nil || sub.State != OpAwaitingApproval || len(seen) != 1 || seen[0].PlanHash != sub.PlanHash {
				t.Fatalf("%+v %v %+v", sub, err, seen)
			}
			id := string(sub.Operation)
			ok := Approval{Principal: bob, Interactive: true}
			if err := p.r.CheckDecider(ctx, p.tn, id, ok, DeciderApproval); err != nil {
				t.Fatalf("bob: %v", err)
			}
			self := Approval{Principal: alice.Requester, Interactive: true}
			if err := p.r.CheckDecider(ctx, p.tn, id, self, DeciderReview); !errors.Is(err, ErrSelfApproval) {
				t.Fatalf("self: %v", err)
			}
			bad := Expiry{Operation: id, ExpireCall: ExpireCall{Reason: ExpireExpired, RequestRef: "REQ-2"}}
			if err := p.r.ExpireRequest(ctx, p.tn, bad); !errors.Is(err, ErrExpireRef) {
				t.Fatalf("foreign ref: %v", err)
			}
			good := Expiry{Operation: id, ExpireCall: ExpireCall{Reason: ExpireExpired, RequestRef: "REQ-1"}}
			rollback := errors.New("caller failed")
			err = p.db.WithTenant(ctx, p.tn, func(ctx context.Context, tx store.Tx) error {
				if err := p.r.ExpireRequestTx(ctx, tx, p.tn, good); err != nil {
					return err
				}
				return rollback
			})
			if !errors.Is(err, rollback) || p.opState(sub.Operation) != string(OpAwaitingApproval) {
				t.Fatalf("rollback: %v %s", err, p.opState(sub.Operation))
			}
			if err := p.r.ExpireRequest(ctx, p.tn, good); err != nil || p.opState(sub.Operation) != string(OpRejected) {
				t.Fatalf("expire: %v %s", err, p.opState(sub.Operation))
			}
		})
	})
}
