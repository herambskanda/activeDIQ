package operation

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

type observingGate struct {
	holdGate
	hashes *[]string
}

func (g observingGate) OnHeld(_ context.Context, _ store.Tx, op HeldOperation, _ string) error {
	*g.hashes = append(*g.hashes, op.PlanHash)
	return nil
}

// K6: the final decision on a lapsed plan re-plans before queueing. An unchanged plan is queued; a
// drifted one is held again and the gate is told the new hash.
func TestReplanBeforeQueueTellsTheGate(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		for _, drift := range []bool{false, true} {
			var hashes []string
			p := newPRig(t, s, rigOpt{gate: observingGate{holdGate: holdGate{route: Route{Kind: RouteHold, Ref: "REQ-1"}}, hashes: &hashes}})
			sub, err := p.r.SubmitDirectory(ctx, p.req(itemIn{GUID: "a", Want: "n"}))
			if err != nil || sub.State != OpAwaitingApproval {
				t.Fatalf("%+v %v", sub, err)
			}
			p.exec(`UPDATE public.operations SET plan_valid_until = now() - interval '1 hour'`)
			if drift {
				p.dir.set("a", "drifted")
			}
			got, err := p.r.ApproveRequest(ctx, p.tn, string(sub.Operation), sub.PlanHash, "REQ-1", p.set(sub, Approval{Principal: bob, Interactive: true}))
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case !drift && (got.State != OpQueued || got.PlanHash != sub.PlanHash || len(hashes) != 1):
				t.Fatalf("unchanged: %+v, gate told %v", got, hashes)
			case drift && (got.State != OpAwaitingApproval || got.PlanHash == sub.PlanHash || len(hashes) != 2 || hashes[1] != got.PlanHash):
				t.Fatalf("drifted: %+v, gate told %v", got, hashes)
			}
		}
	})
}
