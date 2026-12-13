package operation

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// stepUpWhenAction declares step-up by predicate over the Input instead of the static flag.
type stepUpWhenAction struct {
	Action
	when func(Input) (bool, error)
}

func (a stepUpWhenAction) Describe() Descriptor {
	d := a.Action.Describe()
	d.StepUpWhen = a.when
	return d
}

// F-M2b-1 (ADR-0005 amendment B9): approving a held Store operation reads StepUpWhen, not only the
// static StepUp flag.
func TestApproveStoreHonoursStepUpWhen(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		s := newSRig(t, srv)
		ctx := context.Background()
		const id = ActionID("thing.item.setwhen")
		reg, err := NewRegistry(stepUpWhenAction{
			Action: s.kv.setAction(t, id, Reversible, false),
			when:   func(in Input) (bool, error) { return bytes.Contains(in, []byte("sensitive")), nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg := s.r.cfg
		cfg.Registry = reg
		if s.r, err = NewRunner(cfg); err != nil {
			t.Fatal(err)
		}
		s.gate.set(holdGate{route: Route{Kind: RouteHold}})
		hold := func(name, val string) Result {
			t.Helper()
			h, err := s.r.SubmitStore(ctx, Request{Tenant: s.tn, Actor: human("alice"), Action: id, Operation: newOpID(),
				Input: Input(`{"Name":"` + name + `","Value":"` + val + `"}`), FreshStepUp: true})
			if err != nil || !h.Held {
				t.Fatalf("held: %+v %v", h, err)
			}
			return h
		}
		sensitive, plain := hold("a", "sensitive"), hold("b", "plain")
		s.gate.set(PermissionOnly{})
		stale := approver("dave")
		stale.FreshStepUp = false

		if _, err := s.r.ApproveStore(ctx, s.tn, string(sensitive.Operation), sensitive.PlanHash, stale); !errors.Is(err, ErrStepUpRequired) {
			t.Fatalf("predicate true, no fresh step-up: %v", err)
		}
		if got := s.kv.get("a").val; got != "" {
			t.Fatalf("refused approval applied %q", got)
		}
		res, err := s.r.ApproveStore(ctx, s.tn, string(plain.Operation), plain.PlanHash, stale)
		if err != nil || res.State != OpSucceeded {
			t.Fatalf("predicate false: %+v %v", res, err)
		}
	})
}
