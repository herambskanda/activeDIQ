package reportsql_test

// ADR-0011 SE3 "the template itself": the search statement's outer query reads only the hit set and the
// ceiling-hit row. A table or a second scan in the outer SELECT, ORDER BY, window or LIMIT would let the
// caller see (or pay for) rows the scope hid, so the test fails when the outer query gains a relation.

import (
	"regexp"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

const keyTable = "inventory_search_keys"

var searchSchema = func() reportsql.MapSchema {
	m := reportsql.MapSchema{}
	for t, cols := range schema {
		m[t] = cols
	}
	m[keyTable] = map[string]reportsql.ColKind{"tenant_id": reportsql.KindGUID, "connection_id": reportsql.KindGUID, "object_guid": reportsql.KindGUID,
		"key_kind": reportsql.KindInt, "key": reportsql.KindText, "norm_version": reportsql.KindInt, "key_id": reportsql.KindInt}
	m["inventory_search_trigrams"] = map[string]reportsql.ColKind{"tenant_id": reportsql.KindGUID, "trgm": reportsql.KindText, "key_id": reportsql.KindInt}
	return m
}()

func searchSource(t *testing.T) reportsql.SearchSource {
	t.Helper()
	src, err := reportsql.NewSearchSource(searchSchema, keyTable, "inventory_search_trigrams", anchorT(), "kind", "state", "enabled", "display_name")
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// outerQuery returns the text of the final SELECT: everything after the last top-level CTE, found by the
// template's own head "SELECT cl.c," and checked to occur exactly once.
func outerQuery(t *testing.T, sql string) (outer, ctes string) {
	t.Helper()
	const head = " SELECT cl.c, "
	if strings.Count(sql, head) != 1 {
		t.Fatalf("the statement has %d outer SELECTs, want exactly 1:\n%s", strings.Count(sql, head), sql)
	}
	i := strings.Index(sql, head)
	return sql[i:], sql[:i]
}

var relationRef = regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s+([A-Za-z_][A-Za-z0-9_."]*)`)

func Test_search_template_outer_query_reads_only_hits_and_ceiling_hit(t *testing.T) {
	ou := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: authz.ObjectID{15: 1}, Root: authz.ObjectID{15: 2}}}})
	nc := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: authz.ObjectID{15: 1}, Root: authz.ObjectID{15: 2}}}})
	two := authztest.ReadScope(
		authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: authz.ObjectID{15: 1}, Root: authz.ObjectID{15: 2}}}},
		authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: authz.ObjectID{15: 1}, Root: authz.ObjectID{15: 3}}}})
	texts := []string{"praman", "Priya Raman", "praman@example.test", `EXAMPLE\praman`, "S-1-5-21-1-2-3-1105", "a", "x'; DROP TABLE t; --"}
	after := &reportsql.SearchAfter{Class: reportsql.ClassPrefix, Name: "priya", Connection: "00000000-0000-4000-8000-000000000001", Object: "00000000-0000-4000-8000-000000000002"}

	n := 0
	for sname, sc := range map[string]authz.ReadScope{"ou": ou, "naming_context": nc, "two_grants": two} {
		for _, text := range texts {
			p, err := searchkey.Classify(text)
			if err != nil {
				continue // a refused text never reaches the template
			}
			for _, a := range []*reportsql.SearchAfter{nil, after} {
				for _, types := range [][]reportsql.SearchType{nil, {reportsql.TypeUser}} {
					q := reportsql.SearchQuery{Exact: p.Exact, Prefix: p.Prefix, Fuzzy: p.Fuzzy, Types: types, GroupLimit: 5, Ceiling: 1000, Threshold: 0.3, After: a}
					cq, err := reportsql.CompileSearch(searchSource(t), q, reportsql.SearchScopes{"directory.read": sc})
					if err != nil {
						t.Fatalf("%s %q: %v", sname, text, err)
					}
					sql, _ := cq.Statement()
					n++
					outer, ctes := outerQuery(t, sql)

					// The outer query names exactly the ceiling-hit CTE and the paged hit set.
					var rels []string
					for _, m := range relationRef.FindAllStringSubmatch(outer, -1) {
						rels = append(rels, m[1])
					}
					if len(rels) != 2 || rels[0] != "ceil" || rels[1] != "paged" {
						t.Errorf("%s %q: the outer query reads %v, want [ceil paged]:\n%s", sname, text, rels, outer)
					}
					// No table, no subquery, no second scan in any clause of the outer query.
					for _, bad := range []string{"public.", keyTable, "directory_objects", "(SELECT", "( SELECT", "UNION", "LATERAL", " IN (SELECT", "EXISTS"} {
						if strings.Contains(outer, bad) {
							t.Errorf("%s %q: the outer query holds %q:\n%s", sname, text, bad, outer)
						}
					}
					if strings.Count(strings.ToUpper(outer), "SELECT") != 1 {
						t.Errorf("%s %q: the outer query has a nested SELECT:\n%s", sname, text, outer)
					}
					// The key table is read only by the probes that feed the matched sets, never after
					// the hit set is formed: it does not appear in the hits, visible or paged CTEs.
					if i := strings.Index(ctes, " hits AS ("); i < 0 || strings.Contains(ctes[i:], keyTable) {
						t.Errorf("%s %q: the key table is read at or after the hit set", sname, text)
					}
				}
			}
		}
	}
	if n < 60 {
		t.Fatalf("only %d statements rendered: the matrix is not being exercised", n)
	}
}

// A query that renders no probes (every kind withheld) still has the same outer shape: the empty scope
// path cannot be the one that reads a table.
func Test_search_template_outer_query_shape_holds_for_a_scope_that_reads_nothing(t *testing.T) {
	cq, err := reportsql.CompileSearch(searchSource(t), reportsql.SearchQuery{Exact: nil, GroupLimit: 5, Ceiling: 10, Threshold: 0.3},
		reportsql.SearchScopes{"directory.read": authztest.ReadScope()})
	if err != nil {
		t.Fatal(err)
	}
	sql, _ := cq.Statement()
	outer, _ := outerQuery(t, sql)
	var rels []string
	for _, m := range relationRef.FindAllStringSubmatch(outer, -1) {
		rels = append(rels, m[1])
	}
	if len(rels) != 2 || rels[0] != "ceil" || rels[1] != "paged" || strings.Contains(sql, keyTable) {
		t.Errorf("outer reads %v; key table in statement: %v", rels, strings.Contains(sql, keyTable))
	}
}
