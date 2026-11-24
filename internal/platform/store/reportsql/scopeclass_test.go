package reportsql_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

const auditRead authz.Permission = "audit.read"

var histSchema = reportsql.MapSchema{
	"history_audit_events": {
		"connection_id": reportsql.KindGUID, "nc_guid": reportsql.KindGUID, "object_guid": reportsql.KindGUID,
		"parent_guid": reportsql.KindGUID, "ancestry": reportsql.KindGUIDList, "ancestry_complete": reportsql.KindBool,
		"scope_class": reportsql.KindEnum, "seq": reportsql.KindInt,
	},
}

func historyDataset() report.Dataset {
	a := anchorT()
	a.Table = "history_audit_events"
	return report.Dataset{
		ID: "history.audit_events", Base: report.Relation{Table: "history_audit_events"},
		RowKey: report.SQL("{t}.seq"), Anchors: []report.Anchor{a},
		Columns: []report.Column{{ID: "seq", Label: "Seq", Type: report.TypeInt, Source: report.Attr{Col: "seq"},
			Filter: []report.Op{report.OpEq}, Sortable: true, Default: true}},
		Freshness: report.FreshProjection, Tables: []string{"history_audit_events"},
		RequiresPermission: auditRead, ScopeClass: "scope_class",
	}
}

func historyCompile(t *testing.T, scope authz.ReadScope) (reportsql.Query, error) {
	t.Helper()
	r, err := reportsql.NewRegistry(reportsql.Options{Schema: histSchema}, historyDataset(), usersDataset())
	if err == nil {
		t.Fatal("usersDataset is not in histSchema; expected a schema error")
	}
	r, err = reportsql.NewRegistry(reportsql.Options{Schema: histSchema}, historyDataset())
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	ds, _ := r.Dataset("history.audit_events")
	def := report.Definition{ID: "aud-01", Version: 1, Category: report.CategoryUsers, Title: "Audit", Dataset: "history.audit_events",
		Columns: []report.ColumnID{"seq"}, Presets: []report.Preset{{ID: "all"}}}
	q, err := report.Resolve(def, "all", report.RunParams{}, historyDataset())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	return reportsql.Compile(q, ds, scope, in())
}

func sqlOf(q reportsql.Query) string { s, _ := q.Statement(); return s }

func argsOf(q reportsql.Query) []any { _, a := q.Statement(); return a }

func TestFreshProjectionIsAFreshnessSource(t *testing.T) {
	if err := historyDataset().Validate(); err != nil {
		t.Fatalf("FreshProjection dataset must validate: %v", err)
	}
	d := historyDataset()
	d.Freshness = report.FreshProjection + 1
	if d.Validate() == nil {
		t.Fatal("a source past FreshProjection must stay invalid")
	}
}

func TestScopeClassNeedsPermission(t *testing.T) {
	d := historyDataset()
	d.RequiresPermission = ""
	if d.Validate() == nil {
		t.Fatal("a scope_class dataset without RequiresPermission must be refused")
	}
}

func TestVisible_hidesDatasetWithoutPermission(t *testing.T) {
	r, err := reportsql.NewRegistry(reportsql.Options{Schema: histSchema}, historyDataset())
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Visible(func(authz.Permission) bool { return false }); len(got) != 0 {
		t.Fatalf("runner without audit.read sees %v", got)
	}
	if got := r.Visible(nil); len(got) != 0 {
		t.Fatalf("nil holder sees %v", got)
	}
	got := r.Visible(func(p authz.Permission) bool { return p == auditRead })
	if !slices.Equal(got, []report.DatasetID{"history.audit_events"}) {
		t.Fatalf("holder sees %v", got)
	}
}

func TestCompile_refusesScopeForAnotherPermission(t *testing.T) {
	g := grant([]authz.ScopeTerm{term(authz.TermSubtree, 1, 2)})
	for name, s := range map[string]authz.ReadScope{
		"no provenance": authztest.ReadScope(g),
		"reports.run":   authztest.ReadScopeFor("reports.run", true, g),
	} {
		if _, err := historyCompile(t, s); !errors.Is(err, reportsql.ErrPermissionRequired) {
			t.Errorf("%s: err = %v, want ErrPermissionRequired", name, err)
		}
	}
}

func TestCompile_scopeClassRule(t *testing.T) {
	g := grant([]authz.ScopeTerm{term(authz.TermSubtree, 1, 2)})
	delegated, err := historyCompile(t, authztest.ReadScopeFor(auditRead, false, g))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sqlOf(delegated), `"t"."scope_class"::text = $`) || strings.Contains(sqlOf(delegated), "= ANY($") && argIndex(argsOf(delegated), []string{"store", "tenant"}) >= 0 {
		t.Errorf("delegated runner must see directory rows only:\n%s", sqlOf(delegated))
	}
	if argIndex(argsOf(delegated), []string{report.ScopeStore, report.ScopeTenant}) >= 0 {
		t.Error("a delegated runner must not be offered store or tenant rows")
	}
	if argIndex(argsOf(delegated), report.ScopeDirectory) < 0 {
		t.Error("the directory class must be bound")
	}
	wide, err := historyCompile(t, authztest.ReadScopeFor(auditRead, true, g))
	if err != nil {
		t.Fatal(err)
	}
	if argIndex(argsOf(wide), []string{report.ScopeStore, report.ScopeTenant}) < 0 {
		t.Errorf("a tenant-wide runner must see store and tenant rows:\n%s", sqlOf(wide))
	}
	// Tenant-wide with no delegation scope: directory part renders FALSE, store/tenant remain.
	only, err := historyCompile(t, authztest.ReadScopeFor(auditRead, true))
	if err != nil {
		t.Fatal(err)
	}
	if argIndex(argsOf(only), []string{report.ScopeStore, report.ScopeTenant}) < 0 || !strings.Contains(sqlOf(only), "FALSE") {
		t.Errorf("tenant-only runner:\n%s", sqlOf(only))
	}
	// No delegation and not tenant-wide: nothing at all.
	none, err := historyCompile(t, authztest.ReadScopeFor(auditRead, false))
	if err != nil {
		t.Fatal(err)
	}
	if argIndex(argsOf(none), []string{report.ScopeStore, report.ScopeTenant}) >= 0 {
		t.Error("a runner with neither reach must not see store or tenant rows")
	}
}

func TestReadScope_tokenNarrowingDropsTenantWide(t *testing.T) {
	inc := []authz.ScopeTerm{term(authz.TermSubtree, 1, 2)}
	s := authz.NewReadScope([]authz.ScopeGrant{{Include: inc}}, &authz.TokenLayer{Include: inc}, nil, nil, "").Granting(auditRead, true)
	if s.TenantWide() {
		t.Fatal("a narrowed token must not be tenant-wide")
	}
	a := authz.NewReadScope(nil, nil, nil, nil, "").Granting(auditRead, true)
	b := authz.NewReadScope(nil, nil, nil, nil, "").Granting(auditRead, false)
	if a.Fingerprint() == b.Fingerprint() {
		t.Fatal("tenant-wide must change the fingerprint")
	}
}
