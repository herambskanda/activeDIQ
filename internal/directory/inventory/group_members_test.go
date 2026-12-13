package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func (e *env) readMembers(t *testing.T, r *inventory.ObjectReader, tid tenant.ID, scope authz.ReadScope, req inventory.GroupMembersRequest) (inventory.GroupMembers, error) {
	t.Helper()
	var m inventory.GroupMembers
	err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) (err error) {
		m, err = r.ReadGroupMembers(ctx, tx, tid, scope, req)
		return
	})
	return m, err
}

// AC33: the members and both counts are those the caller may see; a nested member shows the path it comes through;
// past 100 the list stops and says more; a miss is the object read's one error.
func TestReadGroupMembers_ScopeAndCap(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		alice := hUser{guid: hGUID(1, 1), sam: "alice", rid: 2001, read: 15}.obs()
		en := false
		alice.Enabled = &en
		bob := hUser{guid: hGUID(1, 2), sam: "bob", rid: 2002, read: 15}.obs()
		hidden := hUser{guid: hGUID(1, 3), sam: "hidden", rid: 2003, read: 15, parent: hDom}.obs()
		hidden.Ancestry = []inventory.GUID{inventory.GUID(hDom)}
		hidden.DN = "CN=hidden,DC=example,DC=test"
		team := hGroup(hGUID(2, 2), "Team", 3002, hGUID(1, 2))
		staff := hGroup(hGUID(2, 1), "Staff", 3001, hGUID(1, 1), hGUID(1, 3), hGUID(2, 2))
		obs := []inventory.Observation{alice, bob, hidden, team, staff}
		var many []string
		for i := 0; i < inventory.GroupMembersCap+1; i++ {
			u := hUser{guid: hGUID(4, i+1), sam: fmt.Sprintf("m%03d", i), rid: uint32(5000 + i), read: 15}.obs()
			obs = append(obs, u)
			many = append(many, hGUID(4, i+1))
		}
		obs = append(obs, hGroup(hGUID(2, 3), "Big", 3003, many...))
		if _, err := e.populate(t, e.adA, hBase, obs...); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		names := func(m inventory.GroupMembers) string {
			out := ""
			for _, it := range m.Items {
				out += it.Name + ";"
			}
			return out
		}
		staffReq := inventory.GroupMembersRequest{Object: rpID(hGUID(2, 1))}

		direct, err := e.readMembers(t, r, e.a, e.scopeOU(e.adA), staffReq)
		if err != nil {
			t.Fatal(err)
		}
		if names(direct) != "Team;alice;" && names(direct) != "alice;Team;" {
			t.Errorf("direct names = %q (the member outside the OU must not show)", names(direct))
		}
		if !direct.Listed || direct.DirectCount != 2 || direct.EffectiveCount != 3 || direct.More {
			t.Errorf("counts = %+v", direct)
		}
		for _, it := range direct.Items {
			if it.Name == "alice" && (it.Enabled == nil || *it.Enabled || it.Kind != "user" || len(it.ViaPath) != 0) {
				t.Errorf("alice = %+v", it)
			}
		}
		whole, err := e.readMembers(t, r, e.a, e.scopeNC(e.adA), staffReq)
		if err != nil || whole.DirectCount != 3 {
			t.Errorf("whole domain: %+v, %v", whole, err)
		}

		req := staffReq
		req.Effective = true
		eff, err := e.readMembers(t, r, e.a, e.scopeOU(e.adA), req)
		if err != nil || len(eff.Items) != 3 {
			t.Fatalf("effective: %+v, %v", eff, err)
		}
		for _, it := range eff.Items {
			if it.Name == "bob" && (len(it.ViaPath) != 1 || it.ViaPath[0] != "Team") {
				t.Errorf("bob via = %q", it.ViaPath)
			}
		}

		big, err := e.readMembers(t, r, e.a, e.scopeNC(e.adA), inventory.GroupMembersRequest{Object: rpID(hGUID(2, 3))})
		if err != nil || len(big.Items) != inventory.GroupMembersCap || !big.More || big.DirectCount != inventory.GroupMembersCap+1 {
			t.Errorf("cap: %d items, more %v, direct %d, %v", len(big.Items), big.More, big.DirectCount, err)
		}
		if len(big.Items) > 0 && big.Items[0].Name != "m000" {
			t.Errorf("first by name = %q", big.Items[0].Name)
		}

		for name, c := range map[string]struct {
			tid   tenant.ID
			scope authz.ReadScope
			guid  string
		}{
			"missing":      {e.a, e.scopeNC(e.adA), hGUID(2, 99)},
			"empty_scope":  {e.a, authz.ReadScope{}, hGUID(2, 1)},
			"not_a_group":  {e.a, e.scopeNC(e.adA), hGUID(1, 1)},
			"other_tenant": {e.b, e.scopeNC(e.adA), hGUID(2, 1)},
		} {
			if _, err := e.readMembers(t, r, c.tid, c.scope, inventory.GroupMembersRequest{Object: rpID(c.guid)}); !errors.Is(err, inventory.ErrObjectNotFound) {
				t.Errorf("%s: err = %v, want ErrObjectNotFound", name, err)
			}
		}
	})
}
