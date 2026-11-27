package authz_test

import (
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
)

// withPolicy builds a scope whose requester grant includes sub(9) and whose policy is the given grants.
func withPolicy(tok *authz.TokenLayer, pol *authz.PolicyLayer) authz.ReadScope {
	return authz.NewReadScope([]authz.ScopeGrant{{Include: []authz.ScopeTerm{term(authz.TermSubtree, 1, 9)}}}, tok, pol, nil, "")
}

func pgrant(inc ...authz.ScopeTerm) authz.ScopeGrant { return authz.ScopeGrant{Include: inc} }

func TestPolicyLayer_admits_only_what_both_requester_and_policy_admit(t *testing.T) {
	sub := func(r byte) authz.ScopeTerm { return term(authz.TermSubtree, 1, r) }
	in := viewIn(12, 10, 9) // under OU 12 under OU 10 under head 9
	cases := []struct {
		name string
		s    authz.ReadScope
		want bool
	}{
		{"no policy layer", withPolicy(nil, nil), true},
		{"policy covers the object", withPolicy(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(sub(10))}}), true},
		{"policy covers another OU only", withPolicy(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(sub(11))}}), false},
		{"union of policy grants", withPolicy(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(sub(11)), pgrant(sub(12))}}), true},
		{"policy exclude removes it", withPolicy(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{{Include: []authz.ScopeTerm{sub(10)}, Exclude: []authz.ScopeTerm{sub(12)}}}}), false},
		{"an exclude of one policy grant does not touch another", withPolicy(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{
			{Include: []authz.ScopeTerm{sub(10)}, Exclude: []authz.ScopeTerm{sub(12)}}, pgrant(sub(9))}}), true},
		{"unusable policy exclude drops only its grant", withPolicy(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{
			{Include: []authz.ScopeTerm{sub(10)}, Exclude: []authz.ScopeTerm{{Kind: 0, Connection: oid(1), Root: oid(5)}}}}}), false},
		{"policy wider than the requester cannot widen", authz.NewReadScope(
			[]authz.ScopeGrant{pgrant(sub(11))}, nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(sub(9))}}, nil, ""), false},
		{"policy include of an unknown kind matches nothing", withPolicy(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(authz.ScopeTerm{Kind: 99, Connection: oid(1), Root: oid(10)})}}), false},
		{"policy and token both narrow", withPolicy(&authz.TokenLayer{Include: []authz.ScopeTerm{sub(10)}}, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(sub(12))}}), true},
		{"token admits but policy does not", withPolicy(&authz.TokenLayer{Include: []authz.ScopeTerm{sub(10)}}, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(sub(11))}}), false},
		{"policy admits but token does not", withPolicy(&authz.TokenLayer{Include: []authz.ScopeTerm{sub(11)}}, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(sub(10))}}), false},
		{"policy layer with no grants", withPolicy(nil, &authz.PolicyLayer{}), false},
	}
	for _, c := range cases {
		if got := c.s.Admits(in); got != c.want {
			t.Errorf("%s: Admits = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestPolicyLayer_empty_and_accessor(t *testing.T) {
	if !withPolicy(nil, &authz.PolicyLayer{}).Empty() {
		t.Error("a policy layer with no grants must make the scope Empty")
	}
	if withPolicy(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(term(authz.TermSubtree, 1, 10))}}).Empty() {
		t.Error("a policy with a grant must not make the scope Empty")
	}
	if _, ok := withPolicy(nil, nil).Policy(); ok {
		t.Error("no policy layer must report false")
	}
	in := &authz.PolicyLayer{Grants: []authz.ScopeGrant{pgrant(term(authz.TermSubtree, 1, 10))}}
	s := withPolicy(nil, in)
	in.Grants[0].Include[0].Root = oid(77) // the caller's slice must not alias the scope
	got, ok := s.Policy()
	if !ok || got.Grants[0].Include[0].Root != oid(10) {
		t.Fatalf("scope aliased the caller's policy: %+v", got)
	}
	got.Grants[0].Include[0].Root = oid(78) // nor may a holder widen it through the accessor
	if again, _ := s.Policy(); again.Grants[0].Include[0].Root != oid(10) {
		t.Fatal("Policy() returned the scope's own storage")
	}
}

// A scope without a policy keeps the fingerprint it had before the layer existed: runs stored before
// the upgrade are still readable (reports §6.6). The values are from the code before T-0917.
func TestFingerprint_without_a_policy_is_unchanged(t *testing.T) {
	g := []authz.ScopeGrant{
		{Include: []authz.ScopeTerm{term(authz.TermSubtree, 1, 10), term(authz.TermOneLevel, 1, 11)}, Exclude: []authz.ScopeTerm{term(authz.TermSubtree, 1, 12)}},
		{Include: []authz.ScopeTerm{term(authz.TermNamingContext, 2, 9)}},
	}
	for name, c := range map[string]struct {
		s    authz.ReadScope
		want string
	}{
		"grants":         {authz.NewReadScope(g, nil, nil, nil, ""), "e55d6acdc031ffcf5d310e2436f91ded28a12e52648fa9d887e95f05b0d0cdd9"},
		"grants + token": {authz.NewReadScope(g, &authz.TokenLayer{Include: []authz.ScopeTerm{term(authz.TermSubtree, 1, 10)}}, nil, nil, ""), "85a06c66dd2431738be529e5e2ffcd1d513ab6ea017103e8bf44e54ab2aafb7d"},
	} {
		fp := c.s.Fingerprint()
		if got := fmt.Sprintf("%x", fp); got != c.want {
			t.Errorf("%s: fingerprint %s, want %s", name, got, c.want)
		}
	}
}

func TestFingerprint_policy_layer(t *testing.T) {
	a, b, x := term(authz.TermSubtree, 1, 10), term(authz.TermSubtree, 1, 11), term(authz.TermSubtree, 1, 12)
	req := []authz.ScopeGrant{{Include: []authz.ScopeTerm{a, b}}}
	mk := func(tok *authz.TokenLayer, pol *authz.PolicyLayer) [32]byte {
		return authz.NewReadScope(req, tok, pol, []authz.ScopeReason{"r"}, "text").Fingerprint()
	}
	none := mk(nil, nil)
	pol := mk(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{{Include: []authz.ScopeTerm{a}}, {Include: []authz.ScopeTerm{b}, Exclude: []authz.ScopeTerm{x}}}})
	if pol == none {
		t.Fatal("a policy layer must change the fingerprint")
	}
	if mk(nil, &authz.PolicyLayer{}) == none {
		t.Fatal("an empty policy layer (grants nothing) must differ from no policy layer")
	}
	reordered := mk(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{{Include: []authz.ScopeTerm{b}, Exclude: []authz.ScopeTerm{x}}, {Include: []authz.ScopeTerm{a}}}})
	if reordered != pol {
		t.Error("grant order in the policy layer must not change the fingerprint")
	}
	other := mk(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{{Include: []authz.ScopeTerm{a}}, {Include: []authz.ScopeTerm{b, x}}}})
	if other == pol {
		t.Error("moving an exclude to an include must change the fingerprint")
	}
	// The same terms as a requester grant and as a policy grant are different scopes.
	asGrant := authz.NewReadScope([]authz.ScopeGrant{{Include: []authz.ScopeTerm{a}}}, nil, nil, nil, "").Fingerprint()
	asPolicy := authz.NewReadScope([]authz.ScopeGrant{{Include: []authz.ScopeTerm{a}}}, nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{{Include: []authz.ScopeTerm{a}}}}, nil, "").Fingerprint()
	if asGrant == asPolicy {
		t.Error("policy layer collided with its absence")
	}
	// A token layer and a policy layer with the same terms differ.
	tokOnly := mk(&authz.TokenLayer{Include: []authz.ScopeTerm{a}}, nil)
	polOnly := mk(nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{{Include: []authz.ScopeTerm{a}}}})
	if tokOnly == polOnly {
		t.Error("token layer and policy layer must not collide")
	}
}

func TestPolicyLayer_connections_and_search_roots_intersect(t *testing.T) {
	sub := func(c, r byte) authz.ScopeTerm { return term(authz.TermSubtree, c, r) }
	s := authz.NewReadScope(
		[]authz.ScopeGrant{{Include: []authz.ScopeTerm{sub(1, 10), sub(2, 20)}}},
		nil, &authz.PolicyLayer{Grants: []authz.ScopeGrant{{Include: []authz.ScopeTerm{sub(2, 21), sub(3, 30)}}}}, nil, "")
	if got := s.Connections(); len(got) != 1 || got[0] != oid(2) {
		t.Errorf("Connections = %v, want only connection 2 (the requester's and the policy's)", got)
	}
	if got := s.SearchRoots(oid(1)); got != nil {
		t.Errorf("SearchRoots(1) = %v, want none: the policy does not reach connection 1", got)
	}
	if got := s.SearchRoots(oid(3)); got != nil {
		t.Errorf("SearchRoots(3) = %v, want none: the requester does not reach connection 3", got)
	}
	if got := s.SearchRoots(oid(2)); len(got) != 1 || got[0].Root != oid(20) {
		t.Errorf("SearchRoots(2) = %v, want the requester's root", got)
	}
	unusable := authz.NewReadScope([]authz.ScopeGrant{{Include: []authz.ScopeTerm{sub(1, 10)}}}, nil,
		&authz.PolicyLayer{Grants: []authz.ScopeGrant{{Include: []authz.ScopeTerm{sub(1, 10)}, Exclude: []authz.ScopeTerm{{Connection: oid(1), Root: oid(5)}}}}}, nil, "")
	if got := unusable.SearchRoots(oid(1)); got != nil {
		t.Errorf("a policy grant with an unusable exclude reaches nothing, got %v", got)
	}
	if got := unusable.Connections(); len(got) != 0 {
		t.Errorf("Connections = %v, want none", got)
	}
}
