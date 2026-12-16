package rbac

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

var holdPerms = []authz.Permission{"compliance.hold.set", "compliance.hold.release"}

// Legal hold authority is personal to an account: no group, token or automation policy exercises it.
func TestHoldRefusedToGroupTokenAndAutomation(t *testing.T) {
	const tn = "33333333-3333-4333-8333-333333333333" // ctxT's tenant
	tgt := authority.TargetRef{GUID: tn, Class: "legal_hold"}
	roots := []Root{{Kind: TenantStore, Connection: tn, GUID: tn}}
	own := []Assignment{{ID: "a", Permissions: holdPerms, Roots: roots}}
	auto := Assignment{ID: "p", Subject: SubjectAutomation, Permissions: holdPerms, Roots: roots}
	tok := authz.Token{Permissions: holdPerms, ExpiresAt: time.Now().Add(time.Hour)}
	for _, perm := range holdPerms {
		for name, c := range map[string]struct {
			a     *Authorizer
			chain authority.Chain
		}{
			"group":      {newAz(t, fakeSrc{sub: []Assignment{groupAssign(holdPerms, roots)}}, WithMembership(fakeMembers{g: member})), human(acct)},
			"token":      {newAz(t, fakeSrc{as: own}, WithTokens(fakeTokens{tok: tok})), tokenChain(apiTok)},
			"automation": {newAz(t, fakeSrc{as: own, sub: []Assignment{auto}}), tokenChain(authority.Principal{ID: policy, Kind: authority.Automation})},
		} {
			if err := c.a.Authorize(ctxT(), c.chain, perm, tgt, authority.Facts{Exists: true}); !errors.Is(err, ErrDenied) {
				t.Errorf("%s, %s: want denied, got %v", name, perm, err)
			}
		}
		if err := newAz(t, fakeSrc{as: own}).Authorize(ctxT(), human(acct), perm, tgt, authority.Facts{Exists: true}); err != nil {
			t.Errorf("personal grant, %s: %v", perm, err)
		}
	}
}

// DM-34.I1 and DM-36.I1: the tenant owner may delegate the hold permissions to a custom role held by an
// account, and by no other kind of subject.
func TestOwnerDelegatesHoldToACustomRole(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, g, root := grantsSetup(t, s)
		owner := human(ownerAcct)
		role := "c0000000-0000-4000-8000-000000000001"
		if err := e.do(t, func(ctx context.Context, tx store.Tx) error {
			return g.CreateRole(ctx, tx, owner, role, "compliance-officer", Tier1, holdPerms)
		}); err != nil {
			t.Fatal(err)
		}
		grant := func(id string, sub SubjectRef) error {
			return e.do(t, func(ctx context.Context, tx store.Tx) error {
				return g.Grant(ctx, tx, owner, GrantInput{ID: id, RoleID: role, Subject: sub, Roots: []Root{root}})
			})
		}
		if err := grant("c0000000-0000-4000-8000-000000000002", SubjectRef{Kind: SubjectAccount, Account: userAcct}); err != nil {
			t.Fatal(err)
		}
		if err := grant("c0000000-0000-4000-8000-000000000003", SubjectRef{Kind: SubjectAutomation, Automation: policy}); !errors.Is(err, ErrControlPlanePersonal) {
			t.Errorf("automation policy: %v", err)
		}
	})
}
