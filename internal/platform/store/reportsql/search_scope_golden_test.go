package reportsql_test

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

var updateScopeGolden = flag.Bool("update-search-scope-golden", false, "rewrite testdata/search_scope_statements.golden (record on main before a change)")

// T-2627 S2 guard: the read-scope predicate is part of the compiled search statement, so a change to how a
// search runs must leave the compiled text and its bound arguments byte-identical for every read-scope class
// (no grant reading anything, naming context, subtree, both, two grants). The golden was recorded on main
// (1d09f35a3) before the S2 change.
func Test_search_scope_predicate_sql_unchanged_by_S2(t *testing.T) {
	term := func(k authz.TermKind, root byte) authz.ScopeTerm {
		return authz.ScopeTerm{Kind: k, Connection: authz.ObjectID{15: 1}, Root: authz.ObjectID{15: root}}
	}
	scopes := []struct {
		name string
		sc   authz.ReadScope
	}{
		{"nothing", authztest.ReadScope()},
		{"naming_context", authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{term(authz.TermNamingContext, 2)}})},
		{"subtree", authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{term(authz.TermSubtree, 2)}})},
		{"both_terms", authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{term(authz.TermNamingContext, 2), term(authz.TermSubtree, 3)}})},
		{"two_grants", authztest.ReadScope(
			authz.ScopeGrant{Include: []authz.ScopeTerm{term(authz.TermSubtree, 2)}},
			authz.ScopeGrant{Include: []authz.ScopeTerm{term(authz.TermNamingContext, 3)}})},
	}
	var b strings.Builder
	for _, s := range scopes {
		for _, text := range []string{"praman", "Priya Raman"} {
			p, err := searchkey.Classify(text)
			if err != nil {
				t.Fatal(err)
			}
			cq, err := reportsql.CompileSearch(searchSource(t), reportsql.SearchQuery{Exact: p.Exact, Prefix: p.Prefix, Fuzzy: p.Fuzzy, GroupLimit: 5, Ceiling: 1000, Threshold: 0.3},
				reportsql.SearchScopes{"directory.read": s.sc})
			if err != nil {
				t.Fatalf("%s %q: %v", s.name, text, err)
			}
			sql, args := cq.Statement()
			fmt.Fprintf(&b, "=== %s / %s\n%s\nargs: %#v\n\n", s.name, text, sql, args)
		}
	}
	path := filepath.Join("testdata", "search_scope_statements.golden")
	if *updateScopeGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != b.String() {
		t.Errorf("the compiled search statements or their bound arguments changed; scope predicate must stay identical (diff %s against a fresh render)", path)
	}
}
