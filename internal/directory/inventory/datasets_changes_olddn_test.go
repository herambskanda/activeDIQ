package inventory_test

// M2a-report-old-dns: a change row keeps the DN of that observation, which after a move or a delete can name an
// OU the caller may not see. Only a domain-wide caller reads it; everyone else reads the dn cell of a change
// row only when it equals the object's current DN.

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const (
	oldOU    = "Secret-Ward"
	hHidden  = "dddddddd-0000-4000-8000-000000000009" // the OU no scoped caller below may see
	peopleDN = ",OU=People,DC=example,DC=test"
	hiddenDN = ",OU=" + oldOU + ",DC=example,DC=test"
)

var oldDNCols = []report.ColumnID{"change_id", "object_guid", "change_kind", "name", "sam_account_name", "domain", "dn"}

// oldDNWorld: alice and bob are edited in the hidden OU and then moved into People; carl is deleted and the
// tombstone carries a new DN; dora is deleted and the observation keeps her DN.
func oldDNWorld(t *testing.T, e *env, c inventory.ConnectionID) {
	t.Helper()
	e.hStructure(t, c)
	user := func(i int, sam, dnTail, parent, desc string, st inventory.ObjectState) inventory.Observation {
		o := hUser{guid: hGUID(1, i), sam: sam, rid: uint32(1100 + i), uac: i64(uacNormal), read: 15, parent: parent}.obs()
		o.DN, o.State = "CN="+sam+dnTail, st
		o.Attributes = map[string]any{"description": desc}
		return o
	}
	live, gone := inventory.ObjLive, inventory.ObjDeleted
	step := func(h int, obs ...inventory.Observation) {
		if _, err := e.populate(t, c, hBase.Add(time.Duration(h)*time.Hour), obs...); err != nil {
			t.Fatal(err)
		}
	}
	step(1, ouObs(hHidden, oldOU, hDom, hDom), user(1, "alice", hiddenDN, hHidden, "v1", live), user(2, "bob", hiddenDN, hHidden, "v1", live),
		user(3, "carl", peopleDN, hOU, "v1", live), user(4, "dora", peopleDN, hOU, "v1", live))
	if err := e.pass(t, c, hDom, hBase.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	step(3, user(1, "alice", hiddenDN, hHidden, "v2", live), user(2, "bob", hiddenDN, hHidden, "v2", live))
	step(4, user(1, "alice", peopleDN, hOU, "v2", live), user(2, "bob", peopleDN, hOU, "v2", live),
		user(3, "carl", ",CN=Deleted Objects,DC=example,DC=test", hOU, "v1", gone), user(4, "dora", peopleDN, hOU, "v1", gone))
}

// oldDNScopes are the scope shapes that see the four users where they are now and are not domain-wide.
func oldDNScopes(c inventory.ConnectionID) map[string]authz.ReadScope {
	term := func(k authz.TermKind, root string) authz.ScopeTerm {
		return authz.ScopeTerm{Kind: k, Connection: rpID(string(c)), Root: rpID(root)}
	}
	nc, ou := term(authz.TermNamingContext, hDom), term(authz.TermSubtree, hOU)
	wide := authz.ScopeGrant{Include: []authz.ScopeTerm{nc}}
	narrow := authz.ScopeGrant{Include: []authz.ScopeTerm{ou}}
	return map[string]authz.ReadScope{
		"subtree":       authztest.ReadScope(narrow),
		"one_level":     authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{term(authz.TermOneLevel, hOU)}}),
		"nc_exclude":    authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{nc}, Exclude: []authz.ScopeTerm{term(authz.TermSubtree, hHidden)}}),
		"narrow_policy": authztest.ReadScopeWithPolicy(authz.PolicyLayer{Grants: []authz.ScopeGrant{narrow}}, wide),
		"narrow_token":  authztest.ReadScopeWithToken(authz.TokenLayer{Include: []authz.ScopeTerm{ou}}, wide),
	}
}

func Test_changes_old_dn_hidden_from_scoped(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		reg := e.registry(t)
		c := e.adA
		oldDNWorld(t, e, c)
		now := hBase.Add(24 * time.Hour)
		run := func(t *testing.T, sc authz.ReadScope, where report.Expr, sort ...report.SortKey) hResult {
			t.Helper()
			return e.run(t, reg, hQuery{dataset: inventory.DatasetObjectChanges, cols: oldDNCols, scope: sc, now: now, where: where, sort: sort})
		}
		// dns is "name change_kind" -> dn cell, and it fails on any other cell that names the hidden OU.
		dns := func(t *testing.T, r hResult) map[string]string {
			t.Helper()
			out := map[string]string{}
			for _, row := range r.rows {
				out[cellStr(row, "name")+" "+cellStr(row, "change_kind")] = cellStr(row, "dn")
				for col, cell := range row {
					if col != "dn" && strings.Contains(string(cell.DigestValue()), oldOU) {
						t.Errorf("column %s names the old OU", col)
					}
				}
			}
			return out
		}
		wide := e.scopeNC(c)
		all := dns(t, run(t, wide, nil))
		for k, want := range map[string]string{
			"alice edited": "CN=alice" + hiddenDN, "alice moved": "CN=alice" + peopleDN,
			"bob edited": "CN=bob" + hiddenDN, "bob moved": "CN=bob" + peopleDN,
			"carl deleted": "CN=carl" + peopleDN, "dora deleted": "CN=dora" + peopleDN,
		} {
			if all[k] != want {
				t.Errorf("domain-wide %s: dn = %q, want %q (rows %v)", k, all[k], want, all)
			}
		}

		oldFull := "CN=alice" + hiddenDN
		edited := report.Cmp{Column: "change_kind", Op: report.OpEq, Value: report.EnumV("edited")}
		probes := map[string]report.Expr{
			"contains": report.Cmp{Column: "dn", Op: report.OpContains, Value: report.TextV(oldOU)},
			"prefix":   report.Cmp{Column: "dn", Op: report.OpPrefix, Value: report.TextV("CN=alice,OU=Secret")},
			"eq":       report.Cmp{Column: "dn", Op: report.OpEq, Value: report.TextV(oldFull)},
			"in":       report.Cmp{Column: "dn", Op: report.OpIn, Values: []report.Value{report.TextV(oldFull)}},
			"present":  report.And{Terms: []report.Expr{edited, report.Cmp{Column: "dn", Op: report.OpPresent}}},
		}
		for name, where := range probes {
			if r := run(t, wide, where); r.count == 0 {
				t.Errorf("domain-wide filter %s matched nothing: the probe proves nothing", name)
			}
		}
		asc, desc := report.SortKey{Column: "dn", Dir: report.Asc}, report.SortKey{Column: "dn", Dir: report.Desc}
		reversed := slices.Clone(run(t, wide, edited, asc).order)
		slices.Reverse(reversed)
		if got := run(t, wide, edited, desc).order; !slices.Equal(got, reversed) || len(got) != 2 {
			t.Errorf("domain-wide dn sort: asc and desc are not reverses: %v / %v", got, reversed)
		}

		for shape, sc := range oldDNScopes(c) {
			t.Run(shape, func(t *testing.T) {
				got := dns(t, run(t, sc, nil))
				want := map[string]string{
					"alice edited": "", "alice moved": "CN=alice" + peopleDN,
					"bob edited": "", "bob moved": "CN=bob" + peopleDN,
					// a tombstone DN differs from the DN before the delete: blank; an unchanged DN shows
					"carl deleted": "", "dora deleted": "CN=dora" + peopleDN,
				}
				for k, w := range want {
					if v, ok := got[k]; !ok || v != w {
						t.Errorf("%s: present %v dn = %q, want %q", k, ok, v, w)
					}
				}
				if len(got) != len(want) {
					t.Errorf("rows = %v", got)
				}
				for name, where := range probes {
					if r := run(t, sc, where); len(r.rows) != 0 || r.count != 0 {
						t.Errorf("filter %s matched the old DN: rows %d count %d", name, len(r.rows), r.count)
					}
				}
				// two rows whose hidden DNs order opposite ways keep one order whichever way they are sorted
				if a, d := run(t, sc, edited, asc).order, run(t, sc, edited, desc).order; !slices.Equal(a, d) {
					t.Errorf("sorting reorders rows by the hidden DN: %v / %v", a, d)
				}
				if n := e.distinctDNs(t, reg, sc, now); n["edited"] != 0 || n["moved"] != 2 {
					t.Errorf("distinct dn per change kind = %v, want edited 0 and moved 2", n)
				}
			})
		}
		if n := e.distinctDNs(t, reg, wide, now); n["edited"] != 2 {
			t.Errorf("domain-wide distinct dn per change kind = %v, want edited 2", n)
		}
	})
}

// distinctDNs groups the change rows by change kind and counts the distinct DNs of each group (the group
// compile path); dn itself is not Groupable.
func (e *env) distinctDNs(t *testing.T, reg *reportsql.Registry, sc authz.ReadScope, now time.Time) map[string]int64 {
	t.Helper()
	src := slices.IndexFunc(inventory.Datasets(), func(d report.Dataset) bool { return d.ID == inventory.DatasetObjectChanges })
	ds, ok := reg.Dataset(inventory.DatasetObjectChanges)
	if src < 0 || !ok {
		t.Fatal("no change dataset")
	}
	def := report.Definition{ID: "t0958-02", Version: 1, Category: report.CategoryUsers, Title: "Old DN", Dataset: inventory.DatasetObjectChanges,
		Columns: []report.ColumnID{"change_id"}, Presets: []report.Preset{{ID: "all"}}}
	g := report.Group{Keys: []report.GroupKey{{Column: "change_kind"}}, Measures: []report.Measure{{ID: "m1", Fn: report.FnCountDistinct, Column: "dn"}}}
	q, err := report.Resolve(def, "all", report.RunParams{Group: &g}, inventory.Datasets()[src])
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	cq, err := reportsql.Compile(q, ds, sc, reportsql.Inputs{Now: now})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	out := map[string]int64{}
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		_, err := reportsql.Exec(ctx, tx, cq, 100, func(_ context.Context, rows []report.Row) error {
			for _, r := range rows {
				out[r.Cells[0].Text()] = r.Cells[1].Int()
			}
			return nil
		})
		return err
	}); err != nil {
		t.Fatalf("grouped: %v", err)
	}
	return out
}
