package reportsql_test

// M2a-F4 decision 1 and tests 32a to 32d: CompileObjectHistory draws the caller's scope with the one renderer
// every statement family shares, binds every value, and renders an empty scope as FALSE.

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

const (
	histObj  = "00000000-0000-4000-8000-0000000000a1"
	histConn = "00000000-0000-4000-8000-000000000001"
	histCh   = "00000000-0000-4000-8000-0000000000c1"
)

var historySchema = func() reportsql.MapSchema {
	m := reportsql.MapSchema{}
	for t, cols := range schema {
		m[t] = cols
	}
	obj := map[string]reportsql.ColKind{}
	for c, k := range schema["directory_objects"] {
		obj[c] = k
	}
	for _, c := range []string{"tenant_id"} {
		obj[c] = reportsql.KindGUID
	}
	for _, c := range []string{"dn", "rdn"} {
		obj[c] = reportsql.KindText
	}
	obj["observed_at"] = reportsql.KindTime
	m["directory_objects"] = obj
	m["directory_object_changes"] = map[string]reportsql.ColKind{
		"tenant_id": reportsql.KindGUID, "connection_id": reportsql.KindGUID, "change_id": reportsql.KindGUID, "object_guid": reportsql.KindGUID,
		"change_kind": reportsql.KindText, "attributes_changed": reportsql.KindTextList, "dn": reportsql.KindText, "observed_at": reportsql.KindTime,
		"operation_id": reportsql.KindGUID, "operation_principal": reportsql.KindText,
	}
	m["directory_object_member_changes"] = map[string]reportsql.ColKind{
		"tenant_id": reportsql.KindGUID, "connection_id": reportsql.KindGUID, "change_id": reportsql.KindGUID, "member_guid": reportsql.KindGUID, "action": reportsql.KindText,
	}
	return m
}()

func memAnchor() report.Anchor {
	a := anchorT()
	a.ID = "mem"
	a.Mode = report.FilterAnchor
	return a
}

func historySource(t *testing.T) reportsql.ObjectHistorySource {
	t.Helper()
	src, err := reportsql.NewObjectHistorySource(historySchema, anchorT(), memAnchor())
	if err != nil {
		t.Fatalf("NewObjectHistorySource: %v", err)
	}
	return src
}

func historyQuery(scope authz.ReadScope) reportsql.ObjectHistoryQuery {
	return reportsql.ObjectHistoryQuery{Object: histObj, ObjectKinds: []string{"user", "inetorgperson"}, Limit: 50, Scope: scope}
}

var bindNum = regexp.MustCompile(`\$\d+`)

func norm(s string) string { return bindNum.ReplaceAllLiteralString(s, "$N") }

func scopeShapes() map[string]authz.ReadScope {
	inc := grant([]authz.ScopeTerm{term(authz.TermSubtree, 1, 2)})
	incExc := grant([]authz.ScopeTerm{term(authz.TermSubtree, 1, 2)}, term(authz.TermOneLevel, 1, 5))
	second := grant([]authz.ScopeTerm{term(authz.TermNamingContext, 1, 3)})
	return map[string]authz.ReadScope{
		"include":           authztest.ReadScope(inc),
		"include_exclude":   authztest.ReadScope(incExc),
		"two_grants":        authztest.ReadScope(inc, second),
		"naming_context":    authztest.ReadScope(second),
		"policy_layer":      authztest.ReadScopeWithPolicy(authz.PolicyLayer{Grants: []authz.ScopeGrant{second}}, inc),
		"token_layer":       authztest.ReadScopeWithToken(authz.TokenLayer{Include: []authz.ScopeTerm{term(authz.TermSubtree, 1, 2)}}, inc),
		"tenant_wide_grant": authztest.ReadScopeFor("directory.read", true, inc),
	}
}

// 32a (statement level) and 32b: for every grant shape the statement carries the scope predicate the other
// statement families draw, over the object anchor and over the member anchor, and Compile carries it too.
func TestCompileObjectHistory_SameScopeSQLAsCompile(t *testing.T) {
	src := historySource(t)
	for name, sc := range scopeShapes() {
		t.Run(name, func(t *testing.T) {
			st, err := reportsql.CompileObjectHistory(src, historyQuery(sc))
			if err != nil {
				t.Fatal(err)
			}
			sql, _ := st.Statement()
			for _, alias := range []string{"t", "mem"} {
				pred, _, err := reportsql.ScopePredicate(historySchema, anchorT(), `"`+alias+`"`, sc)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(norm(sql), norm(pred)) {
					t.Errorf("alias %s: the statement does not carry the shared scope predicate\n want: %s\n sql: %s", alias, norm(pred), norm(sql))
				}
			}
			// The reports compiler draws the same predicate over its base alias.
			pred, _, _ := reportsql.ScopePredicate(historySchema, anchorT(), `"t"`, sc)
			cq := compile(t, sc, report.RunParams{})
			csql, _ := cq.Statement()
			if !strings.Contains(norm(csql), norm(pred)) {
				t.Errorf("Compile does not carry the predicate the history statement carries:\n%s", norm(csql))
			}
		})
	}
}

// Every value is a bound parameter: hostile text, GUIDs, kinds and the keyset position never reach the statement text.
func TestCompileObjectHistory_BindsEveryValue(t *testing.T) {
	src := historySource(t)
	hostile := "x'; DROP TABLE directory_objects; --"
	pat, err := store.LikePattern{}.Contains(hostile)
	if err != nil {
		t.Fatal(err)
	}
	q := historyQuery(authztest.ReadScope(grant([]authz.ScopeTerm{term(authz.TermSubtree, 1, 2)})))
	q.Connection = histConn
	q.ChangeKinds = []string{"moved", "renamed"}
	q.Text = &pat
	q.After = &reportsql.ObjectHistoryAfter{ObservedAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), Change: histCh}
	st, err := reportsql.CompileObjectHistory(src, q)
	if err != nil {
		t.Fatal(err)
	}
	sql, args := st.Statement()
	for _, lit := range []string{hostile, "DROP TABLE", histObj, histConn, histCh, "2026-12-01"} {
		if strings.Contains(sql, lit) {
			t.Errorf("the statement text holds the value %q", lit)
		}
	}
	if len(args) < 6 {
		t.Errorf("only %d bound arguments", len(args))
	}
	for _, want := range []string{`(c.observed_at, c.change_id) < ($`, "ESCAPE '\\'", "ORDER BY"} {
		if !strings.Contains(sql, want) {
			t.Errorf("the statement lacks %q:\n%s", want, sql)
		}
	}
	if !strings.Contains(sql, "LIMIT $") {
		t.Error("the page size is not a bound LIMIT")
	}
}

// 32d: an empty scope renders FALSE and says why; the statement reads no row.
func TestCompileObjectHistory_EmptyScopeIsFalse(t *testing.T) {
	st, err := reportsql.CompileObjectHistory(historySource(t), historyQuery(authztest.ReadScope()))
	if err != nil {
		t.Fatal(err)
	}
	sql, _ := st.Statement()
	if !strings.Contains(sql, "(FALSE)") {
		t.Errorf("an empty scope must render FALSE:\n%s", sql)
	}
	if !slicesContains(st.ScopeReasons(), "scope_empty") {
		t.Errorf("reasons %v", st.ScopeReasons())
	}
	// A scope whose only term cannot be bound also renders FALSE and never TRUE.
	bad := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree}}})
	st, err = reportsql.CompileObjectHistory(historySource(t), historyQuery(bad))
	if err != nil {
		t.Fatal(err)
	}
	if sql, _ = st.Statement(); !strings.Contains(sql, "(FALSE)") {
		t.Errorf("an unbindable scope must render FALSE:\n%s", sql)
	}
}

func slicesContains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// The scope trims the object and the member anchors, so a member outside it is counted and never selected by name.
func TestCompileObjectHistory_MemberCountsStatementShape(t *testing.T) {
	st, err := reportsql.CompileObjectHistory(historySource(t), historyQuery(authztest.ReadScope(grant([]authz.ScopeTerm{term(authz.TermSubtree, 1, 2)}))))
	if err != nil {
		t.Fatal(err)
	}
	sql, _ := st.Statement()
	// No member identity column is ever selected: only counts leave the statement.
	for _, bad := range []string{"mem.\"display_name\"", "mem.\"sam_account_name\"", "mem.\"dn\"", "mem.\"rdn\"", "m.\"member_guid\"::text"} {
		if strings.Contains(sql, bad) {
			t.Errorf("the statement selects a member identity %q", bad)
		}
	}
	if !strings.Contains(sql, "count(*) FILTER") {
		t.Errorf("member counts are not aggregate counts:\n%s", sql)
	}
}

func TestCompileObjectHistory_RefusesBadInput(t *testing.T) {
	src := historySource(t)
	good := authztest.ReadScope(grant([]authz.ScopeTerm{term(authz.TermSubtree, 1, 2)}))
	for name, mod := range map[string]func(*reportsql.ObjectHistoryQuery){
		"object not a guid":     func(q *reportsql.ObjectHistoryQuery) { q.Object = "1; DROP" },
		"object upper case":     func(q *reportsql.ObjectHistoryQuery) { q.Object = strings.ToUpper(histObj) },
		"connection not a guid": func(q *reportsql.ObjectHistoryQuery) { q.Connection = "x" },
		"no object kinds":       func(q *reportsql.ObjectHistoryQuery) { q.ObjectKinds = nil },
		"limit zero":            func(q *reportsql.ObjectHistoryQuery) { q.Limit = 0 },
		"limit too big":         func(q *reportsql.ObjectHistoryQuery) { q.Limit = reportsql.MaxObjectHistoryLimit + 1 },
		"unknown change kind":   func(q *reportsql.ObjectHistoryQuery) { q.ChangeKinds = []string{"edited", "x' OR '1'='1"} },
		"after not a guid":      func(q *reportsql.ObjectHistoryQuery) { q.After = &reportsql.ObjectHistoryAfter{Change: "x"} },
	} {
		q := historyQuery(good)
		mod(&q)
		if _, err := reportsql.CompileObjectHistory(src, q); !errors.Is(err, reportsql.ErrInvalidQuery) {
			t.Errorf("%s: err = %v, want ErrInvalidQuery", name, err)
		}
	}
	if _, err := reportsql.CompileObjectHistory(reportsql.ObjectHistorySource{}, historyQuery(good)); !errors.Is(err, reportsql.ErrInvalidQuery) {
		t.Errorf("zero source: %v", err)
	}
}

func TestNewObjectHistorySource_ChecksTheSchema(t *testing.T) {
	missing := reportsql.MapSchema{}
	for tb, cols := range historySchema {
		missing[tb] = cols
	}
	missing["directory_object_member_changes"] = map[string]reportsql.ColKind{"tenant_id": reportsql.KindGUID}
	if _, err := reportsql.NewObjectHistorySource(missing, anchorT(), memAnchor()); err == nil {
		t.Error("a schema without the member-change columns must be refused")
	}
	if _, err := reportsql.NewObjectHistorySource(historySchema, report.Anchor{}, memAnchor()); err == nil {
		t.Error("an invalid object anchor must be refused")
	}
}

// A stored DN of a moved or renamed row may name folders outside the object's current position, so the header
// row carries a gate that admits only a caller holding a whole naming context in every scope layer (grants,
// policy, token). Anything narrower renders the gate FALSE, and both the shown DN and the filter box go through it.
func TestCompileObjectHistory_HistoricalDNGate(t *testing.T) {
	sub := grant([]authz.ScopeTerm{term(authz.TermSubtree, 1, 2)})
	one := grant([]authz.ScopeTerm{term(authz.TermOneLevel, 1, 2)})
	nc := grant([]authz.ScopeTerm{term(authz.TermNamingContext, 1, 3)})
	ncExc := grant([]authz.ScopeTerm{term(authz.TermNamingContext, 1, 3)}, term(authz.TermSubtree, 1, 5))
	pat, err := store.LikePattern{}.Contains("vault")
	if err != nil {
		t.Fatal(err)
	}
	gate := func(t *testing.T, scope authz.ReadScope) (string, string) {
		t.Helper()
		q := historyQuery(scope)
		q.Text = &pat
		st, err := reportsql.CompileObjectHistory(historySource(t), q)
		if err != nil {
			t.Fatal(err)
		}
		sql, _ := st.Statement()
		_, rest, ok := strings.Cut(sql, `"t".dn AS dn, `)
		g, _, ok2 := strings.Cut(rest, " AS dn_visible")
		if !ok || !ok2 {
			t.Fatalf("the statement has no DN gate:\n%s", sql)
		}
		return g, sql
	}
	const closed = "COALESCE(FALSE, false)"
	for name, sc := range map[string]authz.ReadScope{
		"subtree":             authztest.ReadScope(sub),
		"one_level":           authztest.ReadScope(one),
		"nc_with_exclude":     authztest.ReadScope(ncExc),
		"policy_narrower":     authztest.ReadScopeWithPolicy(authz.PolicyLayer{Grants: []authz.ScopeGrant{sub}}, nc),
		"policy_excludes":     authztest.ReadScopeWithPolicy(authz.PolicyLayer{Grants: []authz.ScopeGrant{ncExc}}, nc),
		"grants_narrower":     authztest.ReadScopeWithPolicy(authz.PolicyLayer{Grants: []authz.ScopeGrant{nc}}, sub),
		"token_narrower":      authztest.ReadScopeWithToken(authz.TokenLayer{Include: sub.Include}, nc),
		"token_excludes":      authztest.ReadScopeWithToken(authz.TokenLayer{Include: nc.Include, Exclude: ncExc.Exclude}, nc),
		"empty":               authztest.ReadScope(),
		"tenant_wide_subtree": authztest.ReadScopeFor("directory.read", true, sub),
	} {
		t.Run("hidden/"+name, func(t *testing.T) {
			if g, _ := gate(t, sc); g != closed {
				t.Errorf("gate = %s, want %s", g, closed)
			}
		})
	}
	for name, sc := range map[string]authz.ReadScope{
		"naming_context":  authztest.ReadScope(nc),
		"union_with_more": authztest.ReadScope(sub, nc, ncExc),
		"policy_wide":     authztest.ReadScopeWithPolicy(authz.PolicyLayer{Grants: []authz.ScopeGrant{sub, nc}}, nc),
		"token_wide":      authztest.ReadScopeWithToken(authz.TokenLayer{Include: nc.Include}, nc),
	} {
		t.Run("shown/"+name, func(t *testing.T) {
			g, sql := gate(t, sc)
			if g == closed {
				t.Fatalf("the gate is closed for a domain-wide caller:\n%s", sql)
			}
			// Only naming-context terms open the gate: no subtree or one-level arm is part of it.
			for _, narrow := range []string{"@>", "parent_guid"} {
				if strings.Contains(g, narrow) {
					t.Errorf("the gate holds a narrow term %q: %s", narrow, g)
				}
			}
			const shown = "CASE WHEN h.dn_visible AND c.change_kind IN ('moved', 'renamed') THEN c.dn END"
			if n := strings.Count(sql, shown); n != 2 {
				t.Errorf("the gated DN appears %d times, want 2 (the column and the filter):\n%s", n, sql)
			}
			if n := strings.Count(sql, "c.dn"); n != 2 {
				t.Errorf("c.dn is read %d times, want only through the gate", n)
			}
		})
	}
}
