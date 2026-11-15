package reportsql_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// groupable is usersDataset with the grouping flags set, and the operators a drill-through needs.
func groupable() report.Dataset {
	ds := usersDataset()
	cols := make([]report.Column, len(ds.Columns))
	copy(cols, ds.Columns)
	for i, c := range cols {
		switch c.ID {
		case "status":
			c.Groupable, c.Filter = true, append(append([]report.Op{}, c.Filter...), report.OpAbsent)
		case "enabled":
			c.Groupable, c.Filter = true, []report.Op{report.OpEq, report.OpAbsent}
		case "sam":
			c.Groupable, c.Filter = true, append(append([]report.Op{}, c.Filter...), report.OpAbsent)
		case "pwd_last_set":
			c.Groupable, c.Filter = true, append(append([]report.Op{}, c.Filter...), report.OpGe, report.OpAbsent)
		case "logons":
			c.Numeric = true
		}
		cols[i] = c
	}
	ds.Columns = cols
	return ds
}

func groupDef() report.Definition {
	d := usersDef()
	d.Columns = []report.ColumnID{"name"}
	return d
}

func resolveGroup(t testing.TB, g *report.Group, filters ...report.Expr) (report.Query, error) {
	t.Helper()
	return report.Resolve(groupDef(), "all", report.RunParams{Group: g, Filters: filters}, groupable())
}

func code(err error) report.Code { c, _ := report.CodeOf(err); return c }

func TestGroup_registry_refusals(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*report.Column)
		col  report.ColumnID
		want string
	}{
		{"groupable multi", func(c *report.Column) { c.Groupable, c.Multi = true, true }, "groups", "Groupable"},
		{"groupable text list", func(c *report.Column) { c.Groupable = true }, "groups", "Groupable"},
		{"groupable per-DC", func(c *report.Column) { c.Groupable = true }, "last_logon", "per-DC"},
		{"groupable with UnknownWhen", func(c *report.Column) { c.Groupable = true }, "lockout_ends_at", "UnknownWhen"},
		{"groupable int", func(c *report.Column) { c.Groupable = true }, "logons", "Numeric"},
		{"numeric on text", func(c *report.Column) { c.Numeric = true }, "sam", "Numeric"},
		{"multi on text", func(c *report.Column) { c.Multi = true }, "sam", "Multi"},
		{"groupable without drill operator", func(c *report.Column) { c.Groupable = true }, "sam", "accept"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ds := usersDataset()
			i := 0
			for j := range ds.Columns {
				if ds.Columns[j].ID == c.col {
					i = j
				}
			}
			cols := append([]report.Column{}, ds.Columns...)
			c.mut(&cols[i])
			ds.Columns = cols
			_, err := reportsql.NewRegistry(opts(), ds)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), string(c.col)) {
				t.Fatalf("err = %v, want one naming %q and %q", err, c.col, c.want)
			}
		})
	}
	// A secret JSON key is refused whole, so it cannot be a key either.
	ds := usersDataset()
	ds.Columns = append(append([]report.Column{}, ds.Columns...), report.Column{ID: "pw", Label: "pw", Type: report.TypeText, Groupable: true,
		Source: report.JSONAttr{Col: "attributes", Key: "unicodePwd", As: report.TypeText}, Filter: []report.Op{report.OpEq, report.OpAbsent}})
	if _, err := reportsql.NewRegistry(opts(), ds); err == nil || !strings.Contains(err.Error(), "secret") {
		t.Fatalf("secret key: %v", err)
	}
	// Count columns are Numeric, never Groupable (Dataset.Validate).
	if _, err := reportsql.NewRegistry(opts(), groupable()); err != nil {
		t.Fatalf("the flagged fixture is refused: %v", err)
	}
}

func TestGroup_validation(t *testing.T) {
	key := func(c report.ColumnID) report.GroupKey { return report.GroupKey{Column: c} }
	cnt := report.Measure{ID: "m1", Fn: report.FnCount}
	cases := []struct {
		name string
		g    report.Group
		want report.Code
	}{
		{"no keys", report.Group{}, report.CodeTooManyGroupKeys},
		{"three keys", report.Group{Keys: []report.GroupKey{key("status"), key("enabled"), key("sam")}}, report.CodeTooManyGroupKeys},
		{"five measures", report.Group{Keys: []report.GroupKey{key("status")}, Measures: []report.Measure{cnt, {ID: "m2", Fn: report.FnCount}, {ID: "m3", Fn: report.FnCount}, {ID: "m4", Fn: report.FnCount}, {ID: "m5", Fn: report.FnCount}}}, report.CodeTooManyMeasures},
		{"unknown key", report.Group{Keys: []report.GroupKey{key("nope")}}, report.CodeUnknownColumn},
		{"not groupable", report.Group{Keys: []report.GroupKey{key("name")}}, report.CodeBadGroupKey},
		{"duplicate key", report.Group{Keys: []report.GroupKey{key("status"), key("status")}}, report.CodeBadGroupKey},
		{"bucket on enum", report.Group{Keys: []report.GroupKey{{Column: "status", Bucket: report.BucketDay}}}, report.CodeBadGroupBucket},
		{"time key without a bucket", report.Group{Keys: []report.GroupKey{key("pwd_last_set")}}, report.CodeBadGroupBucket},
		{"undefined bucket", report.Group{Keys: []report.GroupKey{{Column: "pwd_last_set", Bucket: 99}}}, report.CodeBadGroupBucket},
		{"admin-chosen measure ID", report.Group{Keys: []report.GroupKey{key("status")}, Measures: []report.Measure{{ID: "x; DROP", Fn: report.FnCount}}}, report.CodeBadMeasure},
		{"count with column", report.Group{Keys: []report.GroupKey{key("status")}, Measures: []report.Measure{{ID: "m1", Fn: report.FnCount, Column: "logons"}}}, report.CodeBadMeasure},
		{"sum of a time", report.Group{Keys: []report.GroupKey{key("status")}, Measures: []report.Measure{{ID: "m1", Fn: report.FnSum, Column: "pwd_last_set"}}}, report.CodeBadMeasure},
		{"avg of a non-numeric", report.Group{Keys: []report.GroupKey{key("status")}, Measures: []report.Measure{{ID: "m1", Fn: report.FnAvg, Column: "sam"}}}, report.CodeBadMeasure},
		{"count_distinct of a non-groupable", report.Group{Keys: []report.GroupKey{key("status")}, Measures: []report.Measure{{ID: "m1", Fn: report.FnCountDistinct, Column: "name"}}}, report.CodeBadMeasure},
		{"having an absent measure", report.Group{Keys: []report.GroupKey{key("status")}, Having: &report.GroupFilter{Measure: "m3", Op: report.OpGt, Value: report.IntV(1)}}, report.CodeBadGroupHaving},
		{"having with a bad operator", report.Group{Keys: []report.GroupKey{key("status")}, Having: &report.GroupFilter{Measure: "_group_size", Op: report.OpContains, Value: report.IntV(1)}}, report.CodeBadGroupHaving},
		{"sort by a non-key column", report.Group{Keys: []report.GroupKey{key("status")}, Sort: report.SortKey{Column: "sam", Dir: report.Asc}}, report.CodeBadSort},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := c.g
			if _, err := resolveGroup(t, &g); code(err) != c.want {
				t.Fatalf("err = %v, want code %s", err, c.want)
			}
		})
	}
	// All six functions, two keys, a bucket, a having and a sort are accepted.
	ok := report.Group{
		Keys: []report.GroupKey{{Column: "pwd_last_set", Bucket: report.BucketMonth}, {Column: "status"}},
		Measures: []report.Measure{{ID: "m1", Fn: report.FnCount}, {ID: "m2", Fn: report.FnCountDistinct, Column: "sam"},
			{ID: "m3", Fn: report.FnMin, Column: "pwd_last_set"}, {ID: "m4", Fn: report.FnSum, Column: "logons"}},
		Having: &report.GroupFilter{Measure: "m4", Op: report.OpGe, Value: report.IntV(0)},
		Sort:   report.SortKey{Column: "m4", Dir: report.Desc},
	}
	if _, err := resolveGroup(t, &ok); err != nil {
		t.Fatalf("a valid Group is refused: %v", err)
	}
	// A per-DC filter next to a Group is refused: those columns are filled after the query.
	g := report.Group{Keys: []report.GroupKey{key("status")}}
	_, err := resolveGroup(t, &g, report.Cmp{Column: "last_logon", Op: report.OpOlderThanDays, Value: report.IntV(30)})
	if code(err) != report.CodeGroupPerDC {
		t.Fatalf("per-DC filter + Group: %v", err)
	}
}

func TestGroup_hash_includes_the_group(t *testing.T) {
	a, _ := resolveGroup(t, &report.Group{Keys: []report.GroupKey{{Column: "status"}}})
	b, _ := resolveGroup(t, &report.Group{Keys: []report.GroupKey{{Column: "enabled"}}})
	c, _ := resolveGroup(t, nil)
	if a.Hash() == b.Hash() || a.Hash() == c.Hash() {
		t.Fatal("the group does not change the hash")
	}
}

func TestGroup_statement_shape_and_binding(t *testing.T) {
	g := report.Group{
		Keys:     []report.GroupKey{{Column: "pwd_last_set", Bucket: report.BucketMonth}, {Column: "status"}},
		Measures: []report.Measure{{ID: "m1", Fn: report.FnAvg, Column: "logons"}, {ID: "m2", Fn: report.FnCountDistinct, Column: "sam"}},
		Having:   &report.GroupFilter{Measure: "_group_size", Op: report.OpGt, Value: report.IntV(2)},
		Sort:     report.SortKey{Column: "status", Dir: report.Asc},
	}
	q, err := resolveGroup(t, &g)
	if err != nil {
		t.Fatal(err)
	}
	ds, _ := registry(t, groupable()).Dataset("inventory.users")
	scope := authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x11)}))
	c, err := reportsql.Compile(q, ds, scope, in())
	if err != nil {
		t.Fatal(err)
	}
	sql, args := c.Statement()
	for _, w := range []string{"date_trunc('month', ", ", 'UTC')", "GROUP BY 1, 2", "count(*) OVER () AS group_total", "HAVING count(*) > $", "count(DISTINCT ", "LIMIT $"} {
		if !strings.Contains(sql, w) {
			t.Errorf("SQL lacks %q:\n%s", w, sql)
		}
	}
	if !contains(args, int64(2)) || !contains(args, int64(report.MaxGroups)) {
		t.Errorf("the HAVING value and the group limit must be bound: %v", args)
	}
	for _, bad := range []string{"= 2", "> 2", "1000"} {
		if strings.Contains(sql, bad) {
			t.Errorf("SQL holds the constant %q instead of a placeholder", bad)
		}
	}
	// Limit below the cap wins; above it does not.
	for _, lim := range []struct{ in, want int }{{10, 10}, {5000, report.MaxGroups}} {
		c, _ := reportsql.Compile(q, ds, scope, reportsql.Inputs{Now: fixedNow, Limit: lim.in})
		_, a := c.Statement()
		if !contains(a, int64(lim.want)) {
			t.Errorf("Limit %d: want %d bound, args %v", lim.in, lim.want, a)
		}
	}
	// The count of groups wraps the same grouped relation.
	cc, err := reportsql.CompileCount(q, ds, scope, in())
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := cc.Statement(); !strings.HasPrefix(s, "SELECT count(*) FROM (SELECT ") {
		t.Errorf("count: %s", s)
	}
}

func contains(args []any, v any) bool {
	for _, a := range args {
		if a == v {
			return true
		}
	}
	return false
}

// AC 2 and 4 against the database: keys, measures, (none), N, cut-off and the drill-through.
func TestGroup_exec_none_group_cutoff_and_drill_through(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		withDB(t, s, nil, func(ctx context.Context, tx pgx.Tx) {
			ds, _ := registry(t, groupable()).Dataset("inventory.users")
			scope := authztest.ReadScope(grant([]authz.ScopeTerm{sub(1, 0x11)}))
			// In scope: ann, bob, eve, amy (zed's ancestry is incomplete). enabled: true x2 (ann, amy), false x1 (bob), NULL x1 (eve).
			g := report.Group{
				Keys:     []report.GroupKey{{Column: "enabled"}},
				Measures: []report.Measure{{ID: "m1", Fn: report.FnSum, Column: "logons"}, {ID: "m2", Fn: report.FnCountDistinct, Column: "sam"}, {ID: "m3", Fn: report.FnAvg, Column: "logons"}},
			}
			q, err := resolveGroup(t, &g)
			if err != nil {
				t.Fatal(err)
			}
			c, err := reportsql.Compile(q, ds, scope, in())
			if err != nil {
				t.Fatal(err)
			}
			rows := runAll(t, ctx, tx, c, 100)
			if len(rows) != 3 {
				t.Fatalf("groups = %d, want 3 (true, false, none)", len(rows))
			}
			for _, r := range rows {
				if r.GroupTotal != 3 {
					t.Errorf("group_total = %d, want 3", r.GroupTotal)
				}
			}
			// Default order is the biggest group first; the cells are key, m1, m2, m3, _group_size.
			if rows[0].Cells[0].Kind() != report.CellBool || !rows[0].Cells[0].Bool() || rows[0].Cells[4].Int() != 2 {
				t.Fatalf("first group = %+v", rows[0])
			}
			if rows[0].Cells[1].Int() != 1 || rows[0].Cells[2].Int() != 2 || rows[0].Cells[3].Text() != "1.00" {
				t.Errorf("measures of the true group = %+v (sum 1, 2 distinct sam, avg 1.00)", rows[0].Cells)
			}
			var none *report.Row
			for i := range rows {
				if rows[i].KeyNone[0] {
					none = &rows[i]
				}
			}
			if none == nil || none.Cells[0].Kind() != report.CellAbsent || none.Cells[4].Int() != 1 {
				t.Fatalf("the (none) group = %+v", none)
			}
			// AC 4: drill-through of (none) compiles to IS NULL and returns _group_size rows.
			f, err := report.DrillFilter(g, []report.KeyValue{{None: true}})
			if err != nil {
				t.Fatal(err)
			}
			dq, err := resolveGroupUngrouped(t, f)
			if err != nil {
				t.Fatal(err)
			}
			dc, err := reportsql.Compile(dq, ds, scope, in())
			if err != nil {
				t.Fatal(err)
			}
			if sql, _ := dc.Statement(); !strings.Contains(sql, "IS NULL") {
				t.Errorf("the (none) drill-through is not IS NULL:\n%s", sql)
			}
			if got := runAll(t, ctx, tx, dc, 100); int64(len(got)) != none.Cells[4].Int() || got[0].Key != gs(0x25) {
				t.Fatalf("drill (none) = %v, want eve alone", keys(got))
			}
			// Every shown group drills to exactly _group_size rows.
			for _, r := range rows {
				kv := report.KeyValue{None: r.KeyNone[0]}
				if !kv.None {
					kv.Value = report.BoolV(r.Cells[0].Bool())
				}
				f, _ := report.DrillFilter(g, []report.KeyValue{kv})
				dq, _ := resolveGroupUngrouped(t, f)
				dc, _ := reportsql.Compile(dq, ds, scope, in())
				if got := runAll(t, ctx, tx, dc, 100); int64(len(got)) != r.Cells[4].Int() {
					t.Errorf("drill of %+v = %d rows, _group_size %d", kv, len(got), r.Cells[4].Int())
				}
			}
			// Cut-off: Limit 2 shows 2 groups but N stays 3 (from the window count).
			lc, _ := reportsql.Compile(q, ds, scope, reportsql.Inputs{Now: fixedNow, Limit: 2})
			lr := runAll(t, ctx, tx, lc, 100)
			if len(lr) != 2 || lr[0].GroupTotal != 3 {
				t.Fatalf("cut at 2: %d rows, N = %d", len(lr), lr[0].GroupTotal)
			}
			// HAVING is applied before the window count: N counts only the groups the admin would see.
			hg := g
			hg.Having = &report.GroupFilter{Measure: "_group_size", Op: report.OpGe, Value: report.IntV(2)}
			hq, _ := resolveGroup(t, &hg)
			hc, _ := reportsql.Compile(hq, ds, scope, in())
			hr := runAll(t, ctx, tx, hc, 100)
			if len(hr) != 1 || hr[0].GroupTotal != 1 {
				t.Fatalf("having: %d rows, N = %d", len(hr), hr[0].GroupTotal)
			}
			// Zero groups: no first row, so N is 0 (the run header records group_count = 0).
			zg := g
			zg.Having = &report.GroupFilter{Measure: "_group_size", Op: report.OpGt, Value: report.IntV(99)}
			zq, _ := resolveGroup(t, &zg)
			zc, _ := reportsql.Compile(zq, ds, scope, in())
			if zr := runAll(t, ctx, tx, zc, 100); len(zr) != 0 {
				t.Fatalf("zero groups: %d rows", len(zr))
			}
			// Two keys and a time bucket run, and the count of groups agrees with the rows.
			g2 := report.Group{Keys: []report.GroupKey{{Column: "pwd_last_set", Bucket: report.BucketMonth}, {Column: "status"}}}
			q2, err := resolveGroup(t, &g2)
			if err != nil {
				t.Fatal(err)
			}
			c2, _ := reportsql.Compile(q2, ds, scope, in())
			r2 := runAll(t, ctx, tx, c2, 100)
			cc, _ := reportsql.CompileCount(q2, ds, scope, in())
			if n, err := reportsql.Count(ctx, tx, cc); err != nil || n != int64(len(r2)) || r2[0].GroupTotal != n {
				t.Fatalf("two keys: %d rows, count %d (%v), N %d", len(r2), n, err, r2[0].GroupTotal)
			}
			// A bucket drill returns the rows of the bucket: ann's January 2026 password.
			jan := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			f2, _ := report.DrillFilter(g2, []report.KeyValue{{Value: report.TimeV(jan)}, {Value: report.EnumV("enabled")}})
			dq2, err := resolveGroupUngrouped(t, f2)
			if err != nil {
				t.Fatal(err)
			}
			dc2, _ := reportsql.Compile(dq2, ds, scope, in())
			if got := runAll(t, ctx, tx, dc2, 100); len(got) != 1 || got[0].Key != gs(0x21) {
				t.Fatalf("bucket drill = %v, want ann", keys(got))
			}
		})
	})
}

func resolveGroupUngrouped(t testing.TB, f report.Expr) (report.Query, error) {
	return report.Resolve(groupDef(), "all", report.RunParams{Filters: []report.Expr{f}}, groupable())
}

