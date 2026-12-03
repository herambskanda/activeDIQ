package library_test

// Library batch 7: grouping-logic reports USR-12, USR-13, GRP-06 and CMP-04 (T-1113, reports-2-second-slice
// §6). The seed is a small domain with one user per grouping case; the expected sets and counts are written
// from the seed (who was put in which group), not from the SQL. The Samba comparison is
// reportsgt_grouping_lab_test.go in internal/compose/server (lab build tag).

import (
	"fmt"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/reports/library"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func Test_reports_library_batch7_grouping_reports_equal_seed_truth(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		e := setup(t, srv)
		l, err := library.Load(library.Shipped(), library.Options{Datasets: inventory.Datasets(), Registry: e.registry(t)})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		e.hStructure(t, e.adA)
		var (
			gDU, gA, gB, gNest, gPG = hGUID(2, 1), hGUID(2, 2), hGUID(2, 3), hGUID(2, 4), hGUID(2, 5)
			uOnlyDU                 = hGUID(1, 1) // primary Domain Users, no explicit group
			uDUExplicit             = hGUID(1, 2) // primary Domain Users and also an explicit member of it
			uTwo                    = hGUID(1, 3) // primary Domain Users, explicit in A and B (A is nested in Nest)
			uOne                    = hGUID(1, 4) // primary Domain Users, explicit in A
			uCustom                 = hGUID(1, 5) // primary is a custom group, no explicit membership
			uCustomDU               = hGUID(1, 6) // primary is the custom group, explicit member of Domain Users
			uBoss                   = hGUID(1, 7) // manages uTwo and uOne, reports to uTop
			uTop                    = hGUID(1, 8) // manages uBoss
		)
		user := func(guid, sam string, rid uint32, primary string, primaryRID int64, mgr string) inventory.Observation {
			o := hUser{guid: guid, sam: sam, rid: rid, uac: i64(uacNormal), read: 15, pwdLastSet: hBase, primary: primary}.obs()
			o.PrimaryGroupID = i64(primaryRID)
			if mgr != "" {
				o.Attributes = map[string]any{"manager": "CN=" + mgr + ",OU=People,DC=example,DC=test"}
			}
			return o
		}
		batch := []inventory.Observation{
			user(uOnlyDU, "only-du", 1101, gDU, 513, ""),
			user(uDUExplicit, "du-explicit", 1102, gDU, 513, ""),
			user(uTwo, "two-groups", 1103, gDU, 513, "boss"),
			user(uOne, "one-group", 1104, gDU, 513, "boss"),
			user(uCustom, "custom-primary", 1105, gPG, 1500, ""),
			user(uCustomDU, "custom-and-du", 1106, gPG, 1500, ""),
			user(uBoss, "boss", 1107, gDU, 513, "top"),
			user(uTop, "top", 1108, gDU, 513, ""),
			hGroup(gDU, "Domain Users", 513, uDUExplicit, uCustomDU),
			hGroup(gA, "grp-a", 2002, uTwo, uOne),
			hGroup(gB, "grp-b", 2003, uTwo),
			hGroup(gNest, "grp-nest", 2004, gA),
			hGroup(gPG, "custom-primary-group", 1500),
		}
		if _, err := e.populate(t, e.adA, hBase, batch...); err != nil {
			t.Fatal(err)
		}
		sams := func(rows []b2Row) []string {
			var got []string
			for _, r := range rows {
				got = append(got, r.s("sam_account_name"))
			}
			slices.Sort(got)
			return got
		}
		scope := e.scopeNC(e.adA)
		type run struct {
			id, preset string
			params     report.RunParams
			want       []string
		}
		runs := []run{
			{"usr-12", "all_managers", report.RunParams{}, []string{"boss", "top"}},
			{"usr-12", "manager_based", report.RunParams{Subjects: []authz.ObjectID{rpID(uBoss)}}, []string{"one-group", "two-groups"}},
			{"usr-12", "manager_based", report.RunParams{Subjects: []authz.ObjectID{rpID(uTop), rpID(uBoss)}}, []string{"boss", "one-group", "two-groups"}},
			// Explicit groups only, the primary group left out: two-groups is the only user in two.
			{"usr-13", "more_than_one", report.RunParams{}, []string{"two-groups"}},
			// The primary group counted: one-group (A + Domain Users), two-groups (A, B + DU), custom-and-du (DU + custom primary).
			{"usr-13", "with_primary", report.RunParams{}, []string{"custom-and-du", "one-group", "two-groups"}},
			// Nested groups and the primary group: grp-nest is reached through A, so one-group has A, Nest, DU.
			{"usr-13", "effective", report.RunParams{}, []string{"custom-and-du", "one-group", "two-groups"}},
			// Primary Domain Users and no other explicit group; a user whose primary group is custom is never listed.
			{"grp-06", "only_domain_users", report.RunParams{}, []string{"boss", "du-explicit", "only-du", "top"}},
		}
		for _, r := range runs {
			p := r.params
			p.Columns = []report.ColumnID{"sam_account_name"}
			rows, err := e.runB2(t, l, r.id, r.preset, p, scope, hBase)
			if err != nil {
				t.Fatalf("%s/%s: %v", r.id, r.preset, err)
			}
			if got := sams(rows); !slices.Equal(got, r.want) {
				t.Errorf("%s/%s: rows %v, want %v", r.id, r.preset, got, r.want)
			}
		}
		// The counts behind the rows (the drill-through number equals the cell).
		counts := map[string]map[string]string{
			"two-groups":     {"group_count": "2", "group_count_with_primary": "3", "group_count_effective": "4"},
			"one-group":      {"group_count": "1", "group_count_with_primary": "2", "group_count_effective": "3"},
			"only-du":        {"group_count": "0", "group_count_with_primary": "1", "group_count_effective": "1"},
			"du-explicit":    {"group_count": "0", "group_count_with_primary": "1", "group_count_effective": "1"},
			"custom-primary": {"group_count": "0", "group_count_with_primary": "1", "group_count_effective": "1"},
			"custom-and-du":  {"group_count": "1", "group_count_with_primary": "2", "group_count_effective": "2"},
		}
		cols := []report.ColumnID{"sam_account_name", "group_count", "group_count_with_primary", "group_count_effective", "direct_reports"}
		rows, err := e.runB2(t, l, "usr-01", "all", report.RunParams{Columns: cols}, scope, hBase)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			for col, want := range counts[r.s("sam_account_name")] {
				if got := r.s(col); got != want {
					t.Errorf("%s %s = %s, want %s", r.s("sam_account_name"), col, got, want)
				}
			}
			if want := map[string]string{"boss": "2", "top": "1"}[r.s("sam_account_name")]; want != "" && r.s("direct_reports") != want {
				t.Errorf("%s direct_reports = %s, want %s", r.s("sam_account_name"), r.s("direct_reports"), want)
			}
		}
		// Manager Based Users without a chosen manager is refused: "Pick a manager" is an instruction, not rows.
		if _, err := e.runB2(t, l, "usr-12", "manager_based", report.RunParams{}, scope, hBase); err == nil {
			t.Error("Manager Based Users ran without a manager")
		}
	})
}

// Computers with duplicate attributes: a DNS name is case-insensitive, the count includes the row itself,
// and a twin outside the runner's scope is neither listed nor counted.
func Test_reports_library_batch7_duplicate_dns_names_count_only_in_scope(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		e := setup(t, srv)
		l, err := library.Load(library.Shipped(), library.Options{Datasets: inventory.Datasets(), Registry: e.registry(t)})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		e.hStructure(t, e.adA)
		pc := func(i int, name, dns, parent string) inventory.Observation {
			o := hUser{guid: hGUID(4, i), sam: name + "$", rid: uint32(3000 + i), uac: i64(4096), read: 15, kind: inventory.KindComputer, class: "computer", parent: parent}.obs()
			if dns != "" {
				o.Attributes = map[string]any{"dNSHostName": dns}
			}
			return o
		}
		batch := []inventory.Observation{
			pc(1, "dup-a", "dup.example.test", hOU),
			pc(2, "dup-b", "DUP.Example.Test", hOU),
			pc(3, "dup-c", "dup.example.test", hOU), // three share the name
			pc(4, "solo", "solo.example.test", hOU),
			pc(5, "nameless", "", hOU),
			pc(6, "split-in", "split.example.test", hOU),
			pc(7, "split-out", "split.example.test", hDom), // outside the OU scope
		}
		if _, err := e.populate(t, e.adA, hBase, batch...); err != nil {
			t.Fatal(err)
		}
		run := func(scope authz.ReadScope) map[string]string {
			rows, err := e.runB2(t, l, "cmp-04", "dns_host_name", report.RunParams{Columns: []report.ColumnID{"sam_account_name", "dns_host_name_count"}}, scope, hBase)
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]string{}
			for _, r := range rows {
				got[r.s("sam_account_name")] = r.s("dns_host_name_count")
			}
			return got
		}
		wantNC := map[string]string{"dup-a$": "3", "dup-b$": "3", "dup-c$": "3", "split-in$": "2", "split-out$": "2"}
		if got := run(e.scopeNC(e.adA)); fmt.Sprint(got) != fmt.Sprint(wantNC) {
			t.Errorf("whole domain: %v, want %v", got, wantNC)
		}
		wantOU := map[string]string{"dup-a$": "3", "dup-b$": "3", "dup-c$": "3"}
		if got := run(e.scopeOU(e.adA)); fmt.Sprint(got) != fmt.Sprint(wantOU) {
			t.Errorf("OU scope: %v, want %v (a twin outside the scope is neither listed nor counted)", got, wantOU)
		}
	})
}
