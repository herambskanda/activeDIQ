package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func (e *env) readMembers(t *testing.T, r *inventory.ObjectReader, tid tenant.ID, scope authz.ReadScope, req inventory.GroupMembersRequest) (inventory.GroupMembers, error) {
	t.Helper()
	var m inventory.GroupMembers
	err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) (err error) {
		m, err = r.ReadGroupMembers(ctx, tx, tid, scope, hBase, req)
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
		foundBob := false
		for _, it := range eff.Items {
			if it.Name != "bob" {
				continue
			}
			foundBob = true
			if len(it.ViaPath) != 1 || it.ViaPath[0] != "Team" {
				t.Errorf("bob via = %q", it.ViaPath)
			}
		}
		if !foundBob {
			t.Errorf("bob is missing from the effective members: %+v", eff.Items)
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

// A count that leaves members out is flagged as a lower bound: a member outside the inventory makes the direct
// and effective counts partial, and one in a nested group makes the outer group's effective count partial.
func TestReadGroupMembers_PartialCounts(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		carol := hUser{guid: hGUID(1, 1), sam: "carol", rid: 2001, read: 15}.obs()
		outer, inner, whole := hGUID(2, 1), hGUID(2, 2), hGUID(2, 3)
		if _, err := e.populate(t, e.adA, hBase, carol, hGroup(outer, "Outer", 3001, inner),
			hGroup(inner, "Inner", 3002, hGUID(1, 1), hGUID(9, 9)), hGroup(whole, "Whole", 3003, hGUID(1, 1))); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		for guid, want := range map[string][2]bool{inner: {true, true}, outer: {false, true}, whole: {false, false}} {
			m, err := e.readMembers(t, r, e.a, e.scopeNC(e.adA), inventory.GroupMembersRequest{Object: rpID(guid)})
			if err != nil || m.DirectPartial != want[0] || m.EffectivePartial != want[1] {
				t.Errorf("%s: partial %v %v, want %v (%v)", guid, m.DirectPartial, m.EffectivePartial, want, err)
			}
		}
	})
}

// The flag of a nested group reaches the outer group only when the caller may see the nested one: a hidden nested
// group with a member outside the inventory leaves the outer group unflagged, so the flag tells nothing about it.
func TestReadGroupMembers_HiddenNestedGroupNotFlagged(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		outer, inner := hGUID(2, 1), hGUID(2, 2)
		if _, err := e.populate(t, e.adA, hBase, hGroup(outer, "Outer", 3001, inner),
			hAtRoot(hGroup(inner, "Hidden", 3002, hGUID(9, 9)))); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		req := inventory.GroupMembersRequest{Object: rpID(outer), Effective: true}
		for name, c := range map[string]struct {
			scope authz.ReadScope
			want  bool
		}{"restricted": {e.scopeOU(e.adA), false}, "whole_domain": {e.scopeNC(e.adA), true}} {
			m, err := e.readMembers(t, r, e.a, c.scope, req)
			if err != nil || m.DirectPartial || m.EffectivePartial != c.want {
				t.Errorf("%s: partial %v %v, want false %v (%v)", name, m.DirectPartial, m.EffectivePartial, c.want, err)
			}
		}
	})
}

// hAtRoot moves a group to the domain head, outside the scope of scopeOU.
func hAtRoot(o inventory.Observation) inventory.Observation {
	o.Parent, o.Ancestry = inventory.GUID(hDom), []inventory.GUID{inventory.GUID(hDom)}
	o.DN = o.RDN + ",DC=example,DC=test"
	return o
}

// A group outside a scope that reaches other objects is not found; a hidden group between an in-scope group and an
// in-scope member is masked in the via path; a member by primary group is a direct member.
func TestReadGroupMembers_HiddenGroupsAndPrimaryGroup(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		outer, inner, primary := hGUID(2, 1), hGUID(2, 2), hGUID(2, 3)
		carol := hUser{guid: hGUID(1, 1), sam: "carol", rid: 2001, read: 15}.obs()
		dave := hUser{guid: hGUID(1, 2), sam: "dave", rid: 2002, read: 15, primary: primary}.obs()
		if _, err := e.populate(t, e.adA, hBase, carol, dave, hGroup(outer, "Outer", 3001, inner),
			hAtRoot(hGroup(inner, "Hidden", 3002, hGUID(1, 1))), hGroup(primary, "Primary", 3003)); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		scope := e.scopeOU(e.adA)

		if _, err := e.readMembers(t, r, e.a, scope, inventory.GroupMembersRequest{Object: rpID(inner)}); !errors.Is(err, inventory.ErrObjectNotFound) {
			t.Errorf("hidden group: err = %v, want ErrObjectNotFound", err)
		}

		eff, err := e.readMembers(t, r, e.a, scope, inventory.GroupMembersRequest{Object: rpID(outer), Effective: true})
		if err != nil || len(eff.Items) != 1 || eff.Items[0].Name != "carol" {
			t.Fatalf("effective through a hidden group: %+v, %v", eff, err)
		}
		if via := eff.Items[0].ViaPath; len(via) != 1 || via[0] != "(group outside your scope)" {
			t.Errorf("via = %q, want the hidden group masked", via)
		}

		prim, err := e.readMembers(t, r, e.a, scope, inventory.GroupMembersRequest{Object: rpID(primary)})
		if err != nil || prim.DirectCount != 1 || len(prim.Items) != 1 || prim.Items[0].Name != "dave" || len(prim.Items[0].ViaPath) != 0 {
			t.Errorf("primary-group member: %+v, %v", prim, err)
		}
	})
}

// A group GUID live in two connections: the newest is listed and flagged; with a connection, that one's members
// and no flag; a connection that does not hold it is not found (D7).
func TestReadGroupMembers_Ambiguous(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		c2 := e.conn(t, e.a, connection.KindADForest, connection.TransportLDAPS)
		e.hStructure(t, e.adA)
		e.hStructure(t, c2)
		old := hUser{guid: hGUID(1, 1), sam: "older", rid: 2001, read: 15}.obs()
		recent := hUser{guid: hGUID(1, 2), sam: "newer", rid: 2002, read: 15}.obs()
		if _, err := e.populate(t, e.adA, hBase, old, hGroup(hGUID(2, 1), "Staff", 3001, hGUID(1, 1))); err != nil {
			t.Fatal(err)
		}
		if _, err := e.populate(t, c2, hBase.Add(time.Hour), recent, hGroup(hGUID(2, 1), "Staff", 3001, hGUID(1, 2))); err != nil {
			t.Fatal(err)
		}
		both := authztest.ReadScope(
			authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: rpID(string(e.adA)), Root: rpID(hDom)}}},
			authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: rpID(string(c2)), Root: rpID(hDom)}}})
		r := e.objectReader(t)
		req := inventory.GroupMembersRequest{Object: rpID(hGUID(2, 1))}

		got, err := e.readMembers(t, r, e.a, both, req)
		if err != nil || !got.Ambiguous || got.Connection != string(c2) || len(got.Items) != 1 || got.Items[0].Name != "newer" {
			t.Errorf("without connection: %+v, %v", got, err)
		}
		req.Connection = ptr(rpID(string(e.adA)))
		got, err = e.readMembers(t, r, e.a, both, req)
		if err != nil || got.Ambiguous || got.Connection != string(e.adA) || len(got.Items) != 1 || got.Items[0].Name != "older" {
			t.Errorf("with connection: %+v, %v", got, err)
		}
		req.Connection = ptr(rpID(string(e.adB)))
		if _, err := e.readMembers(t, r, e.a, both, req); !errors.Is(err, inventory.ErrObjectNotFound) {
			t.Errorf("connection without the group: err = %v, want ErrObjectNotFound", err)
		}
	})
}

// A membership too large to expand is not listed: no item, no count, nothing claimed. Not parallel: the closure
// budget is package state.
func TestReadGroupMembers_OverBudget(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		defer inventory.SetClosureBudget(1, 100)()
		e := setup(t, s)
		e.hStructure(t, e.adA)
		a := hUser{guid: hGUID(1, 1), sam: "alice", rid: 2001, read: 15}.obs()
		b := hUser{guid: hGUID(1, 2), sam: "bob", rid: 2002, read: 15}.obs()
		if _, err := e.populate(t, e.adA, hBase, a, b, hGroup(hGUID(2, 1), "Big", 3001, hGUID(1, 1), hGUID(1, 2))); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		for _, effective := range []bool{false, true} {
			got, err := e.readMembers(t, r, e.a, e.scopeNC(e.adA), inventory.GroupMembersRequest{Object: rpID(hGUID(2, 1)), Effective: effective})
			if err != nil {
				t.Fatal(err)
			}
			if got.Listed || len(got.Items) != 0 || got.More || got.DirectCount != 0 || got.EffectiveCount != 0 {
				t.Errorf("effective %v: %+v, want not listed", effective, got)
			}
		}
	})
}
