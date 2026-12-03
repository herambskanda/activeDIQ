package inventory_test

import (
	"context"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
)

// RP11 item 4 (reports.md §3.3, T-2130): grouped runs reveal nothing outside the scope.
//
// The oracle is the ungrouped run of the same dataset under the same scope, which the world's own checks
// already prove leak-free; its rows are grouped in Go and every group, size, measure, N and the (none) group
// must equal the compiled grouped run. A sentinel in any key cell fails, and the drill-through of every
// shown group (including (none), as IS NULL) must return exactly _group_size rows.

type grpRow struct {
	key  string // cellKey of the key cell
	cell report.Cell
	size int64
	m    []report.Cell
	none bool
	n    int64
}

func (e *env) runGrouped(t *testing.T, reg *reportsql.Registry, ds report.DatasetID, g report.Group, now time.Time) []grpRow {
	t.Helper()
	var src report.Dataset
	for _, d := range inventory.Datasets() {
		if d.ID == ds {
			src = d
		}
	}
	rds, _ := reg.Dataset(ds)
	def := report.Definition{ID: "t2130-01", Version: 1, Category: report.CategoryUsers, Title: "T-2130", Dataset: ds,
		Columns: []report.ColumnID{src.Columns[0].ID}, Presets: []report.Preset{{ID: "all"}}}
	q, err := report.Resolve(def, "all", report.RunParams{Group: &g}, src)
	if err != nil {
		t.Fatalf("Resolve grouped %v: %v", g.Keys, err)
	}
	cq, err := reportsql.Compile(q, rds, *e.firstScope, reportsql.Inputs{Now: now})
	if err != nil {
		t.Fatalf("Compile grouped: %v", err)
	}
	var out []grpRow
	err = e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		_, err := reportsql.Exec(ctx, tx, cq, 500, func(_ context.Context, rows []report.Row) error {
			for _, r := range rows {
				nk := len(g.Keys)
				out = append(out, grpRow{key: keyOf(r.Cells[:nk]), cell: r.Cells[0], none: r.KeyNone[0],
					m: r.Cells[nk : len(r.Cells)-1], size: r.Cells[len(r.Cells)-1].Int(), n: r.GroupTotal})
			}
			return nil
		})
		return err
	})
	if err != nil {
		t.Fatalf("grouped run: %v", err)
	}
	return out
}

func keyOf(cs []report.Cell) string {
	var p []string
	for _, c := range cs {
		if c.Kind() == report.CellAbsent {
			p = append(p, "none")
		} else {
			p = append(p, cellKey(c))
		}
	}
	return strings.Join(p, "|")
}

func rpGrouped(t *testing.T, e *env, reg *reportsql.Registry, src report.Dataset, now time.Time) {
	t.Helper()
	if e.firstScope == nil {
		t.Fatal("the world made no dataset run, so there is no scope to group under")
	}
	var groupable, numeric []report.Column
	for _, c := range src.Columns {
		if c.Groupable {
			groupable = append(groupable, c)
		}
		if c.Numeric {
			numeric = append(numeric, c)
		}
	}
	if len(groupable) == 0 {
		t.Fatalf("%s has no Groupable column, so RP11 grouped proves nothing", src.ID)
	}
	ids := []report.ColumnID{}
	for _, c := range append(append([]report.Column{}, groupable...), numeric...) {
		ids = append(ids, c.ID)
	}
	base := e.run(t, reg, hQuery{dataset: src.ID, cols: ids, scope: *e.firstScope, now: now})
	rowsOf := func() []map[report.ColumnID]report.Cell {
		var ks []string
		for k := range base.rows {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		var out []map[report.ColumnID]report.Cell
		for _, k := range ks {
			out = append(out, base.rows[k])
		}
		return out
	}()
	for i, k := range groupable {
		k2 := groupable[(i+1)%len(groupable)]
		bucket := report.BucketNone
		if k.Type == report.TypeTime {
			bucket = report.BucketMonth
		}
		g := report.Group{Keys: []report.GroupKey{{Column: k.ID, Bucket: bucket}}}
		g.Measures = append(g.Measures, report.Measure{ID: "m1", Fn: report.FnCountDistinct, Column: k2.ID})
		var num *report.Column
		if len(numeric) > 0 {
			num = &numeric[i%len(numeric)]
			g.Measures = append(g.Measures,
				report.Measure{ID: "m2", Fn: report.FnMin, Column: num.ID}, report.Measure{ID: "m3", Fn: report.FnMax, Column: num.ID},
				report.Measure{ID: "m4", Fn: report.FnSum, Column: num.ID})
		}
		t.Run(string(k.ID), func(t *testing.T) { checkGrouped(t, e, reg, src, g, k, k2, num, rowsOf, now) })
		if num != nil && i == 0 {
			ga := report.Group{Keys: g.Keys, Measures: []report.Measure{{ID: "m1", Fn: report.FnAvg, Column: num.ID}}}
			t.Run("avg", func(t *testing.T) { checkAvg(t, e, reg, src, ga, k, num, rowsOf, now) })
		}
	}
	// one two-key run per dataset
	if len(groupable) > 1 {
		k1, k2 := groupable[0], groupable[1]
		keyOf2 := func(r map[report.ColumnID]report.Cell) string {
			return bucketKey(k1, r[k1.ID]) + "|" + bucketKey(k2, r[k2.ID])
		}
		want := map[string]int64{}
		for _, r := range rowsOf {
			want[keyOf2(r)]++
		}
		g := report.Group{Keys: []report.GroupKey{{Column: k1.ID, Bucket: bucketFor(k1)}, {Column: k2.ID, Bucket: bucketFor(k2)}}}
		got := map[string]int64{}
		for _, r := range e.runGroupedKeys(t, reg, src.ID, g, now) {
			got[r.key] = r.size
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("two-key groups differ:\n got %v\nwant %v", got, want)
		}
	}
}

func bucketFor(c report.Column) report.Bucket {
	if c.Type == report.TypeTime {
		return report.BucketMonth
	}
	return report.BucketNone
}

// bucketKey is the key of a cell as the grouped run reports it.
func bucketKey(c report.Column, cell report.Cell) string {
	if cell.Kind() == report.CellAbsent {
		return "none"
	}
	if c.Type == report.TypeTime {
		tm := cell.Time().UTC()
		return cellKey(report.TimeCell(time.Date(tm.Year(), tm.Month(), 1, 0, 0, 0, 0, time.UTC)))
	}
	return cellKey(cell)
}

// runGroupedKeys is runGrouped for two keys: the row key joins both key cells.
func (e *env) runGroupedKeys(t *testing.T, reg *reportsql.Registry, ds report.DatasetID, g report.Group, now time.Time) []grpRow {
	return e.runGrouped(t, reg, ds, g, now)
}

func checkGrouped(t *testing.T, e *env, reg *reportsql.Registry, src report.Dataset, g report.Group, k, k2 report.Column, num *report.Column, rows []map[report.ColumnID]report.Cell, now time.Time) {
	type agg struct {
		size     int64
		distinct map[string]bool
		min, max *int64
		sum      *int64
	}
	want := map[string]*agg{}
	for _, r := range rows {
		key := bucketKey(k, r[k.ID])
		a := want[key]
		if a == nil {
			a = &agg{distinct: map[string]bool{}}
			want[key] = a
		}
		a.size++
		if c := r[k2.ID]; c.Kind() != report.CellAbsent {
			a.distinct[bucketKey(k2, c)] = true
		}
		if num != nil {
			if c := r[num.ID]; c.Kind() == report.CellInt {
				v := c.Int()
				if a.min == nil || v < *a.min {
					a.min = &v
				}
				if a.max == nil || v > *a.max {
					a.max = &v
				}
				s := v
				if a.sum != nil {
					s += *a.sum
				}
				a.sum = &s
			}
		}
	}
	got := e.runGrouped(t, reg, src.ID, g, now)
	if len(got) != len(want) {
		t.Fatalf("groups = %d, want %d", len(got), len(want))
	}
	for _, r := range got {
		if strings.Contains(strings.ToLower(r.key), strings.ToLower(sentinel)) {
			t.Errorf("a group key holds a sentinel: %s", r.key)
		}
		if r.n != int64(len(want)) {
			t.Errorf("group_total = %d, want N = %d", r.n, len(want))
		}
		w := want[r.key]
		if w == nil {
			t.Errorf("unexpected group %s", r.key)
			continue
		}
		if r.size != w.size {
			t.Errorf("group %s: _group_size = %d, want %d", r.key, r.size, w.size)
		}
		if r.none != (r.key == "none") {
			t.Errorf("group %s: KeyNone = %v", r.key, r.none)
		}
		if d := r.m[0].Int(); d != int64(len(w.distinct)) {
			t.Errorf("group %s: count_distinct = %d, want %d", r.key, d, len(w.distinct))
		}
		if num != nil {
			for i, p := range []*int64{w.min, w.max, w.sum} {
				c := r.m[i+1]
				if (p == nil) != (c.Kind() == report.CellAbsent) || (p != nil && c.Int() != *p) {
					t.Errorf("group %s: measure %d = %v, want %v", r.key, i+2, c, p)
				}
			}
		}
		drillCheck(t, e, reg, src, g, k, r, now)
	}
}

func checkAvg(t *testing.T, e *env, reg *reportsql.Registry, src report.Dataset, g report.Group, k report.Column, num *report.Column, rows []map[report.ColumnID]report.Cell, now time.Time) {
	sum, n := map[string]*big.Int{}, map[string]int64{}
	for _, r := range rows {
		if c := r[num.ID]; c.Kind() == report.CellInt {
			key := bucketKey(k, r[k.ID])
			if sum[key] == nil {
				sum[key] = new(big.Int)
			}
			sum[key].Add(sum[key], big.NewInt(c.Int()))
			n[key]++
		}
	}
	for _, r := range e.runGrouped(t, reg, src.ID, g, now) {
		if n[r.key] == 0 {
			if r.m[0].Kind() != report.CellAbsent {
				t.Errorf("group %s: avg = %v, want none", r.key, r.m[0])
			}
			continue
		}
		want := new(big.Rat).SetFrac(sum[r.key], big.NewInt(n[r.key])).FloatString(2)
		if r.m[0].Text() != want {
			t.Errorf("group %s: avg = %q, want %q", r.key, r.m[0].Text(), want)
		}
	}
}

// drillCheck: the drill-through of a shown group returns exactly _group_size rows ((none) is IS NULL).
func drillCheck(t *testing.T, e *env, reg *reportsql.Registry, src report.Dataset, g report.Group, k report.Column, r grpRow, now time.Time) {
	kv := report.KeyValue{None: r.none}
	if !r.none {
		switch k.Type {
		case report.TypeBool:
			kv.Value = report.BoolV(r.cell.Bool())
		case report.TypeEnum:
			if r.cell.IsUnknown() {
				kv.Value = report.EnumV(report.UnknownInputMissing)
			} else {
				kv.Value = report.EnumV(r.cell.Text())
			}
		case report.TypeTime:
			kv.Value = report.TimeV(r.cell.Time())
		default:
			kv.Value = report.TextV(r.cell.Text())
		}
	}
	f, err := report.DrillFilter(g, []report.KeyValue{kv})
	if err != nil {
		t.Fatalf("DrillFilter: %v", err)
	}
	res := e.run(t, reg, hQuery{dataset: src.ID, cols: []report.ColumnID{k.ID}, where: f, scope: *e.firstScope, now: now})
	if int64(len(res.rows)) != r.size {
		t.Errorf("group %s: the drill-through returns %d rows, _group_size is %d", r.key, len(res.rows), r.size)
	}
	if r.none {
		joined := strings.Join(res.sql, "\n")
		if !strings.Contains(joined, "IS NULL") {
			t.Errorf("the (none) drill-through is not IS NULL")
		}
	}
}
