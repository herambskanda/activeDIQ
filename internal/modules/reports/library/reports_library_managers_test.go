package library_test

// Users Without Managers and the OU path / Manager columns of USR-01 v2 (T-1478). The seed is one user per
// manager state; the expected sets are written from the seed, not from the SQL.

import (
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/reports/library"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func Test_reports_library_users_without_managers_equal_seed_truth(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		e := setup(t, srv)
		l, err := library.Load(library.Shipped(), library.Options{Datasets: inventory.Datasets(), Registry: e.registry(t)})
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		e.hStructure(t, e.adA)
		type seed struct {
			sam     string
			manager string // the manager attribute; "" none
			read    string // the read marker of manager; "" no marker (not yet resynced)
		}
		seeds := []seed{
			{"boss", "", inventory.ReadNotObserved}, // a manager without one of their own
			{"has-mgr", "CN=boss,OU=People,DC=example,DC=test", inventory.ReadObserved},
			{"mgr-gone", "CN=nobody,OU=People,DC=example,DC=test", inventory.ReadObserved}, // set, but not in the inventory
			{"no-mgr", "", inventory.ReadNotObserved},
			{"denied", "", inventory.ReadUnknownDenied}, // the attribute could not be read: never listed as lacking one
			{"unsynced", "", ""}, // no marker yet (T-2216)
		}
		var batch []inventory.Observation
		for i, s := range seeds {
			o := hUser{guid: hGUID(1, i+1), sam: s.sam, rid: uint32(1100 + i), uac: i64(uacNormal), read: 15, pwdLastSet: hBase}.obs()
			o.DisplayName = s.sam + " Display"
			attr := map[string]any{}
			if s.manager != "" {
				attr["manager"] = s.manager
			}
			if s.read != "" {
				attr["attrRead"] = map[string]any{"manager": s.read}
			}
			o.Attributes = attr
			batch = append(batch, o)
		}
		if _, err := e.populate(t, e.adA, hBase, batch...); err != nil {
			t.Fatal(err)
		}
		rows, err := e.runB2(t, l, "usr-01", "without_manager", report.RunParams{Columns: []report.ColumnID{"sam_account_name", "ou_path", "manager_name"}}, e.scopeNC(e.adA), hBase)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.s("sam_account_name"))
		}
		slices.Sort(got)
		if want := []string{"boss", "no-mgr"}; !slices.Equal(got, want) {
			t.Errorf("Users Without Managers lists %v, want %v", got, want)
		}

		// The Manager column of the all-users preset: the manager's display name, or why there is none.
		all, err := e.runB2(t, l, "usr-01", "all", report.RunParams{Columns: []report.ColumnID{"sam_account_name", "manager_name"}}, e.scopeNC(e.adA), hBase)
		if err != nil {
			t.Fatal(err)
		}
		wantMgr := map[string]string{"has-mgr": "boss Display", "mgr-gone": "(manager not in inventory)"}
		for _, r := range all {
			if w, ok := wantMgr[r.s("sam_account_name")]; ok && r.s("manager_name") != w {
				t.Errorf("%s: Manager %q, want %q", r.s("sam_account_name"), r.s("manager_name"), w)
			}
		}
	})
}
