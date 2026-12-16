package server

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// activeAccounts is true for the accounts it lists; "broken" fails the lookup.
type activeAccounts map[string]bool

func (a activeAccounts) Active(_ context.Context, _ store.Tx, _ tenant.ID, account string) (bool, error) {
	if account == "broken" {
		return false, errors.New("lookup failed")
	}
	return a[account], nil
}

func TestApprovalStandingWithoutAGate(t *testing.T) {
	s := approvalStanding{status: activeAccounts{"bob": true}}
	err := s.Standing(context.Background(), nil, tenant.ID{}, operation.StandingClaim{ApprovedBy: "bob", RequestRef: "req"})
	if !errors.Is(err, operation.ErrStandingUnavailable) {
		t.Fatalf("got %v", err)
	}
}

func TestApprovalStanding(t *testing.T) {
	active := activeAccounts{"ann": true, "bob": true}
	kernel := func(by string) operation.StandingClaim {
		return operation.StandingClaim{Operation: "op", PlanHash: "h", ApprovedBy: by}
	}
	request := func(by string) operation.StandingClaim {
		c := kernel(by)
		c.RequestRef = "req"
		return c
	}
	for name, tc := range map[string]struct {
		claim   operation.StandingClaim
		decided []string
		err     error
		stands  bool
	}{
		"active approver":                  {claim: kernel("bob"), stands: true},
		"disabled or deleted approver":     {claim: kernel("gone")},
		"lookup error":                     {claim: kernel("broken")},
		"no approver":                      {claim: kernel("")},
		"every stage still active":         {claim: request("bob"), decided: []string{"ann", "bob"}, stands: true},
		"an earlier stage approver gone":   {claim: request("bob"), decided: []string{"gone", "bob"}},
		"final approver gone":              {claim: request("gone"), decided: []string{"ann"}},
		"request with no recorded approve": {claim: request("bob")},
		"decisions unreadable":             {claim: request("bob"), decided: []string{"ann"}, err: errors.New("db")},
	} {
		t.Run(name, func(t *testing.T) {
			s := approvalStanding{status: active, deciders: func(context.Context, store.Tx, string, string, string, string) ([]string, error) {
				return tc.decided, tc.err
			}}
			if err := s.Standing(context.Background(), nil, tenant.ID{}, tc.claim); (err == nil) != tc.stands {
				t.Fatalf("stands=%t, got %v", tc.stands, err)
			}
		})
	}
}
