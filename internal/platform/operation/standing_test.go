package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// standingFake refuses the accounts in gone.
type standingFake struct{ gone map[string]bool }

func (f *standingFake) disable(account string) {
	if f.gone == nil {
		f.gone = map[string]bool{}
	}
	f.gone[account] = true
}

func (f *standingFake) Standing(_ context.Context, _ store.Tx, _ tenant.ID, c StandingClaim) error {
	if f.gone[c.ApprovedBy] {
		return errors.New("account is not active")
	}
	return nil
}

func TestCheckStandingFailsClosed(t *testing.T) {
	approved := StandingClaim{Operation: "op", PlanHash: "h", ApprovedBy: "bob"}
	gone := &standingFake{}
	gone.disable("bob")
	for name, tc := range map[string]struct {
		port    Standing
		claim   StandingClaim
		refused bool
	}{
		"never approved needs no port":  {claim: StandingClaim{Operation: "op"}},
		"active approver":               {port: &standingFake{}, claim: approved},
		"no port":                       {claim: approved, refused: true},
		"approver gone or lookup error": {port: gone, claim: approved, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := &Runner{cfg: Config{Standing: tc.port}}
			err := r.checkStanding(context.Background(), nil, tenant.ID{}, tc.claim)
			if tc.refused != errors.Is(err, ErrApprovalLapsed) || (!tc.refused && err != nil) {
				t.Fatalf("refused=%t, got %v", tc.refused, err)
			}
		})
	}
}
