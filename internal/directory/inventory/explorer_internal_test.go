package inventory

import (
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/report"
)

func TestExplorerNameIsTheRDNValueNeverAPath(t *testing.T) {
	for _, c := range []struct{ rdn, display, want string }{
		{"CN=Pat Example", "Other", "Pat Example"},
		{`OU=Sales\, EMEA`, "", "Sales, EMEA"},
		{"DC=corp", "", "corp"},
		{"", "Shown", "Shown"},
		{"CN=a,OU=b", "Shown", "Shown"},
		{"CN=a,OU=b", "", "a"},
		{"not an rdn", "", ""},
	} {
		if got := explorerName(c.rdn, c.display); got != c.want {
			t.Errorf("explorerName(%q, %q) = %q, want %q", c.rdn, c.display, got, c.want)
		}
	}
}

func TestExplorerReachedConnectionsAreTheScopesOwn(t *testing.T) {
	one, two := authz.ObjectID{1}, authz.ObjectID{2}
	term := func(c authz.ObjectID) authz.ScopeTerm {
		return authz.ScopeTerm{Kind: authz.TermSubtree, Connection: c, Root: authz.ObjectID{9}}
	}
	scope := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{term(two), term(one)}})
	first, second := ConnectionID(report.GUIDString(one)), ConnectionID(report.GUIDString(two))
	for _, c := range []struct {
		asked string
		want  []ConnectionID
	}{
		{"", []ConnectionID{first, second}},
		{string(second), []ConnectionID{second}},
		{report.GUIDString(authz.ObjectID{3}), nil},
	} {
		if got := reachedConnections(scope, c.asked); !slices.Equal(got, c.want) {
			t.Errorf("reachedConnections(%q) = %v, want %v", c.asked, got, c.want)
		}
	}
}
