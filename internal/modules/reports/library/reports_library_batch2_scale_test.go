package library_test

// Batch-2 library reports on a larger directory (T-0962; ADR-0010 budgets are calibrated by B13). The test
// loads 20,000 users, 5,000 computers, 1,000 groups (about 40 members each, one chain of nested groups) and
// 100 OUs, then runs every preset of the ten reports to the end and logs the time. It asserts the counts
// that must hold at any size, and that each preset's EXPLAIN plan stays within a budget (planner cost and
// sequential scans of directory_objects). Plan cost comes from table statistics, not the clock, so it is the same
// under load (T-2290); a nested-loop plan costs orders of magnitude more (the planner needs statistics; see
// Test_group_member_counts_at_scale). Timings are logged only.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/reports/library"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func Test_reports_library_batch2_at_scale(t *testing.T) {
	requireScaleFull(t) // loads 25,000 objects
	users, comps, groups, ous := 20000, 5000, 1000, 100
	full := true
	if n, err := strconv.Atoi(os.Getenv("ADIQ_SCALE_USERS")); err == nil && n > 0 { // a smaller load to read plans quickly
		users, comps, full = n, n/4, false // plan budgets are calibrated for the full load only
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		t.Parallel() // each version has its own container; the two loads overlap instead of adding up
		loadStart := time.Now()
		e := setup(t, s)
		reg := e.registry(t)
		l, err := library.Load(library.Shipped(), library.Options{Datasets: inventory.Datasets(), Registry: reg})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		e.hStructure(t, e.adA)
		now := hBase.Add(200 * 24 * time.Hour)
		old := now.Add(-day(300))
		var batch []inventory.Observation
		flush := func() {
			if len(batch) > 0 {
				n, st := len(batch), time.Now()
				defer func() { t.Logf("flush %d took %v", n, time.Since(st).Round(time.Millisecond)) }()
				if _, err := e.populate(t, e.adA, hBase.Add(time.Hour), batch...); err != nil {
					t.Fatal(err)
				}
				batch = batch[:0]
			}
		}
		flushes := 0
		add := func(o inventory.Observation) {
			batch = append(batch, o)
			if len(batch) == 1000 {
				flush()
				if flushes++; flushes%4 == 0 { // keep the planner's statistics current, as autovacuum would
					if err := e.d.ExecOwner(context.Background(), "ANALYZE"); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		members := make([][]string, groups)
		for i := 0; i < users; i++ {
			g := hGUID(1, i+1)
			u := hUser{guid: g, sam: fmt.Sprintf("u%05d", i), rid: uint32(10000 + i), uac: i64(uacNormal), read: allRead, pwdLastSet: now.Add(-day(i % 80))}.obs()
			u.WhenCreated = old
			u.LastLogonTimestamp = now.Add(-day(i % 200))
			// batch 7 (T-1113): every user reports to a manager (one in ten users manages), 513 is the primary group of all
			u.PrimaryGroupID = i64(513)
			u.Attributes = map[string]any{"manager": fmt.Sprintf("CN=u%05d,OU=People,DC=example,DC=test", i/10)}
			members[i%groups] = append(members[i%groups], g)
			members[(i*7+1)%groups] = append(members[(i*7+1)%groups], g)
			add(u)
		}
		for i := 0; i < comps; i++ {
			dup := i
			if i%50 == 49 {
				dup = i - 1 // every fiftieth computer repeats its neighbour's DNS name (T-1113)
			}
			attrs := map[string]any{"operatingSystem": []string{"Windows 11 Pro", "Windows Server 2022 Standard", "Ubuntu"}[i%3], "dNSHostName": fmt.Sprintf("pc%05d.example.test", dup)}
			add(withAttrs(hComputer(hGUID(3, i+1), fmt.Sprintf("PC%05d", i), uint32(50000+i), 4096, attrs), old, attrs))
		}
		for i := 0; i < ous; i++ {
			add(ouObs(hGUID(6, i+1), fmt.Sprintf("ou%03d", i), hOU, hOU, hDom))
		}
		for i := 0; i < groups; i++ {
			m := members[i]
			if i%10 != 9 && i < 500 { // chains of nested groups, nine deep: 0 in 1 in 2 ...
				m = append(m, hGUID(2, i+2))
			}
			g := hGroup(hGUID(2, i+1), fmt.Sprintf("G%04d", i), uint32(2000+i), m...)
			gt := int32(-2147483646)
			g.Facts.GroupType = &gt
			g.WhenCreated = old
			add(g)
		}
		flush()
		// Autovacuum would analyse the tables within minutes; the app role may not ANALYZE them.
		// A bulk load leaves the GIN index's pending list full, which the planner prices as a scan; autovacuum
		// flushes it in production.
		for _, stmt := range []string{"SELECT gin_clean_pending_list('directory_objects_by_ancestry')", "ANALYZE"} {
			if err := e.d.ExecOwner(context.Background(), stmt); err != nil {
				t.Fatal(err)
			}
		}
		t.Logf("setup and load of %d objects took %v", users+comps+ous+groups, time.Since(loadStart).Round(time.Second))
		syncDays := 14
		e.policyTx(t, func(ctx context.Context, tx store.Tx, w inventory.PolicyWriter) error {
			return w.SetDomainPolicy(ctx, tx, e.adA, inventory.GUID(hDom),
				inventory.DomainPolicy{MaxPwdAge: days(domainMaxAge), LockoutDuration: mins(30), LogonSyncIntervalDays: &syncDays, PSOsReadAt: hBase, FunctionalLevel: lvl(7)}, hBase)
		})

		scope := e.scopeNC(e.adA)
		type run struct {
			id, preset string
			rp         report.RunParams
		}
		grpIDs := func(n int) (out []authz.ObjectID) {
			for i := 0; i < n; i++ {
				out = append(out, rpID(hGUID(2, i+1)))
			}
			return
		}
		var runs []run
		for _, id := range []string{"pwd-01", "pwd-02", "grp-01", "grp-04", "cmp-01", "cmp-02", "ctc-01", "ou-01", "usr-12", "usr-13", "grp-06", "cmp-04"} {
			d, _ := l.Definition(id, 0)
			for _, p := range d.Def.Presets {
				if p.Requires != nil {
					continue // Manager Based Users names its managers: run below
				}
				runs = append(runs, run{id: id, preset: p.ID})
			}
		}
		runs = append(runs,
			run{"usr-12", "manager_based", report.RunParams{Subjects: []authz.ObjectID{rpID(hGUID(1, 1)), rpID(hGUID(1, 2))}}},
			run{"grp-02", "members", report.RunParams{Subjects: grpIDs(1)}},
			run{"grp-02", "detailed", report.RunParams{Subjects: grpIDs(1)}},
			run{"grp-02", "detailed", report.RunParams{Subjects: grpIDs(20)}},
			run{"grp-02", "users", report.RunParams{Subjects: grpIDs(1)}},
			run{"grp-03", "groups_for_users", report.RunParams{Subjects: []authz.ObjectID{rpID(hGUID(1, 1))}}},
			run{"grp-03", "groups_for_users", report.RunParams{Subjects: func() (out []authz.ObjectID) {
				for i := 0; i < 100; i++ {
					out = append(out, rpID(hGUID(1, i+1)))
				}
				return
			}()}})
		if os.Getenv("ADIQ_SCALE_PLANS_ONLY") != "" { // the plans below, without the timed runs
			runs = nil
		}
		for _, r := range runs {
			start := time.Now()
			rows, err := e.runB2(t, l, r.id, r.preset, r.rp, scope, now)
			took := time.Since(start)
			pl := e.planOf(t, l, r.id, r.preset, r.rp, scope, now)
			t.Logf("PLAN %s/%s cost=%.0f seqscans=%d", r.id, r.preset, pl.cost, pl.seqScans)
			if err != nil {
				t.Errorf("%s/%s: %v", r.id, r.preset, err)
				continue
			}
			t.Logf("%s/%s (%d subjects): %d rows in %v", r.id, r.preset, len(r.rp.Subjects), len(rows), took.Round(time.Millisecond))
			if full { // wall-clock time depends on machine load, so the plan is what is asserted
				b, ok := planBudgets[r.id]
				if !ok {
					t.Errorf("%s: no plan budget", r.id)
				} else if pl.cost > b.cost || pl.seqScans > b.seqScans {
					t.Errorf("%s/%s plan cost %.0f (budget %.0f), %d seq scans of directory_objects (budget %d): check the query plan",
						r.id, r.preset, pl.cost, b.cost, pl.seqScans, b.seqScans)
				}
			}
		}
		timing := "OFF" // per-node times cost clock reads; ADIQ_SCALE_TIMING=1 asks for them
		if os.Getenv("ADIQ_SCALE_TIMING") != "" {
			timing = "ON"
		}
		planWidth := 170 // ADIQ_SCALE_PLAN_WIDTH widens the lines, for a long filter
		if n, err := strconv.Atoi(os.Getenv("ADIQ_SCALE_PLAN_WIDTH")); err == nil && n > 0 {
			planWidth = n
		}
		all := os.Getenv("ADIQ_SCALE_PLANS") != "" // every plan line, not only the scans of the objects table
		if testing.Verbose() {                     // the plans behind the slowest timings
			for _, k := range [][2]string{{"ou-01", "all"}, {"pwd-01", "never"}, {"grp-02", "members"}, {"grp-01", "no_members"}, {"usr-12", "all_managers"}} {
				d, _ := l.Definition(k[0], 0)
				rp := report.RunParams{}
				if k[0] == "grp-02" {
					rp.Subjects = []authz.ObjectID{rpID(hGUID(2, 1))}
				}
				q, err := report.Resolve(d.Def, k[1], rp, d.Dataset)
				if err != nil {
					t.Fatal(err)
				}
				cq, err := reportsql.Compile(q, d.SQL, scope, reportsql.Inputs{Now: now})
				if err != nil {
					t.Fatal(err)
				}
				text, args := cq.Statement()
				_ = e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
					rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, COSTS OFF, TIMING "+timing+") "+text, args...)
					if err != nil {
						return err
					}
					defer rows.Close()
					for rows.Next() {
						var line string
						if err := rows.Scan(&line); err != nil {
							return err
						}
						if all || strings.Contains(line, "Scan on directory_objects") || strings.Contains(line, "Execution Time") || strings.Contains(line, "Bitmap Index") {
							t.Logf("plan %s/%s: %.*s", k[0], k[1], planWidth, line)
						}
					}
					return rows.Err()
				})
			}
		}
		// counts that must hold at any size
		wantMgrs := (users + 9) / 10 // user i reports to user i/10
		if rows, _ := e.runB2(t, l, "usr-12", "all_managers", report.RunParams{}, scope, now); len(rows) != wantMgrs {
			t.Errorf("usr-12/all_managers rows = %d, want %d", len(rows), wantMgrs)
		}
		if rows, _ := e.runB2(t, l, "cmp-04", "dns_host_name", report.RunParams{}, scope, now); len(rows) != 2*(comps/50) {
			t.Errorf("cmp-04 rows = %d, want %d", len(rows), 2*(comps/50))
		}
		if rows, _ := e.runB2(t, l, "cmp-01", "all", report.RunParams{}, scope, now); len(rows) != comps {
			t.Errorf("cmp-01/all rows = %d, want %d", len(rows), comps)
		}
		if rows, _ := e.runB2(t, l, "grp-01", "all", report.RunParams{}, scope, now); len(rows) < groups {
			t.Errorf("grp-01/all rows = %d, want at least %d", len(rows), groups)
		}
		if rows, _ := e.runB2(t, l, "ou-01", "all", report.RunParams{}, scope, now); len(rows) < ous {
			t.Errorf("ou-01/all rows = %d, want at least %d", len(rows), ous)
		}
	})
}

type planInfo struct {
	cost     float64
	seqScans int // sequential scans of directory_objects anywhere in the plan
}

// planOf EXPLAINs the compiled statement (no execution) and summarises the planner's view.
func (e *env) planOf(t *testing.T, l *library.Library, id, preset string, rp report.RunParams, scope authz.ReadScope, now time.Time) planInfo {
	t.Helper()
	d, _ := l.Definition(id, 0)
	q, err := report.Resolve(d.Def, preset, rp, d.Dataset)
	if err != nil {
		t.Fatal(err)
	}
	cq, err := reportsql.Compile(q, d.SQL, scope, reportsql.Inputs{Now: now})
	if err != nil {
		t.Fatal(err)
	}
	text, args := cq.Statement()
	var raw string
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, "EXPLAIN (FORMAT JSON) "+text, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := rows.Scan(&raw); err != nil {
				return err
			}
		}
		return rows.Err()
	}); err != nil {
		t.Fatalf("explain %s/%s: %v", id, preset, err)
	}
	var top []struct{ Plan map[string]any }
	if err := json.Unmarshal([]byte(raw), &top); err != nil || len(top) != 1 {
		t.Fatalf("explain json %s/%s: %v", id, preset, err)
	}
	var pi planInfo
	pi.cost, _ = top[0].Plan["Total Cost"].(float64)
	var walk func(n map[string]any)
	walk = func(n map[string]any) {
		if n["Node Type"] == "Seq Scan" && n["Relation Name"] == "directory_objects" {
			pi.seqScans++
		}
		if kids, ok := n["Plans"].([]any); ok {
			for _, k := range kids {
				if m, ok := k.(map[string]any); ok {
					walk(m)
				}
			}
		}
	}
	walk(top[0].Plan)
	return pi
}

// planBudgets are twice the planner cost measured at the full load on PostgreSQL 16 and 18 (T-2290), the maximum
// over each report's presets, and the measured number of sequential scans of directory_objects (a plan with more
// has regressed). Several presets are still costly (ou-01 is a correlated count per OU, pwd-01 compares per
// user); a budget is a regression guard, not a promise that the plan is good. Recalibrate with the PLAN log lines.
// T-1181: grp-02/grp-03 price the closure join higher (34-68M, 0.1-0.4 s measured at 20k users, one scan); usr-12,
// usr-13, grp-06 and cmp-04 had no budget on main.
var planBudgets = map[string]struct {
	cost     float64
	seqScans int
}{
	"pwd-01": {1.3e9, 1}, "pwd-02": {6e3, 1},
	"grp-01": {1.6e7, 3}, "grp-02": {1.4e8, 1}, "grp-03": {6.9e7, 1}, "grp-04": {4.7e5, 1},
	"usr-12": {1.8e6, 1}, "usr-13": {6.4e6, 1}, "grp-06": {9.2e5, 1}, "cmp-04": {4.9e5, 1},
	"cmp-01": {6.1e3, 1}, "cmp-02": {6.9e3, 1},
	"ctc-01": {4.5e3, 1}, "ou-01": {4.6e8, 10},
}
