package store

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// A new plan revision spends the approvals made before it, even with an unchanged plan hash, and lets the
// same decider decide again.
func TestSpendVoidsEarlierDecisions(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		id := e.request(e.a, "req", "a1")
		hash := fmt.Sprintf("%064x", 1)
		var op string
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			r, err := Get(ctx, tx, viewer(e.a, "req", false), id)
			op = r.OperationID
			return err
		})
		decide := func() error {
			return e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
				rec, err := Decide(ctx, tx, viewer(e.a, "a1", false), NewDecision{ID: tenanttest.NewID(t).String(),
					RequestID: id, Decision: requests.DecisionApprove, PlanHash: hash})
				if err == nil && len(rec.Stage) != 1 {
					t.Errorf("stage decisions = %d, want 1", len(rec.Stage))
				}
				return err
			})
		}
		approvers := func(want int) {
			e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
				got, err := ApproveDeciders(ctx, tx, e.a.String(), id, op, hash)
				if len(got) != want {
					t.Errorf("approvers = %v, want %d", got, want)
				}
				return err
			})
		}
		if err := decide(); err != nil {
			t.Fatal(err)
		}
		approvers(1)
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error { return Spend(ctx, tx, e.a.String(), op, id, 2) })
		approvers(0)
		if err := decide(); err != nil {
			t.Fatalf("decide on the new revision: %v", err)
		}
		approvers(1)
		if err := decide(); !errors.Is(err, ErrAlreadyDecided) {
			t.Fatalf("second decision on one revision: %v", err)
		}
	})
}
