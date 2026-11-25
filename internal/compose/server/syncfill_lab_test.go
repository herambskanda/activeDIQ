//go:build lab

package server

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1555 (from T-1477 AC1, AC2): objects synced from Samba through the real sync path fill the inputs of
// inventory.users ou_path and manager_guid and inventory.computers cluster_object. The expected values are read
// from the directory with an administrator session, not derived from the code under test.
// Samba proves the LDAP-side mapping; Windows-specific SPN behaviour is not claimed here.
func TestLabSyncFillsOUPathManagerAndClusterSPN(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		l := newIncLab(t, s)
		tag := fmt.Sprintf("t1555-%d", time.Now().UnixNano()%1_000_000)
		o1 := l.admin.CreateOU(tag+"-a", labDom)
		o2 := l.admin.CreateOU(tag+`-b\, c`, o1) // a comma in the name: RDN escaping
		o3 := l.admin.CreateOU(tag+"-c", o2)
		boss := l.admin.CreateUser(tag+"-boss", labDom)
		deep := l.admin.CreateUser(tag+"-deep", o3)
		root := l.admin.CreateUser(tag+"-root", labDom)
		l.admin.ReplaceValues(deep, "manager", boss)
		clus := l.admin.CreateComputer(tag+"-clu", o3)
		l.admin.AddValues(clus, "servicePrincipalName", "MSServerCluster/"+tag+"-clu.lab.activediq.test")
		plain := l.admin.CreateComputer(tag+"-pln", o3)
		l.admin.AddValues(plain, "servicePrincipalName", "MSServerClusterMgmtAPI/"+tag+"-pln")
		l.cycle(t)

		// The chain the directory reports: each parent DN's first RDN value, outermost first, OUs only.
		var chain []string
		for dn := o3; dn != labDom; {
			rdn, rest := splitDN(dn)
			chain = append([]string{rdn}, chain...)
			dn = rest
		}
		wantPath := strings.Join(chain, "/")

		res := func(ds report.DatasetID, cols ...report.ColumnID) map[string]map[report.ColumnID]string {
			t.Helper()
			var reg *reportsql.Registry
			if err := l.db.WithTenant(l.ctx, l.tid, func(ctx context.Context, tx store.Tx) error {
				sc, err := reportsql.CatalogSchema(ctx, tx)
				if err != nil {
					return err
				}
				reg, err = reportsql.NewRegistry(reportsql.Options{Schema: sc, SecretKey: inventory.SecretKey}, inventory.Datasets()...)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			src := slices.IndexFunc(inventory.Datasets(), func(d report.Dataset) bool { return d.ID == ds })
			dset, _ := reg.Dataset(ds)
			def := report.Definition{ID: "t1555-01", Version: 1, Category: report.CategoryUsers, Title: "T-1555", Dataset: ds, Columns: cols,
				Presets: []report.Preset{{ID: "all"}}}
			rq, err := report.Resolve(def, "all", report.RunParams{}, inventory.Datasets()[src])
			if err != nil {
				t.Fatal(err)
			}
			q, err := reportsql.Compile(rq, dset, l.scope, reportsql.Inputs{Now: time.Now(), Limit: 10000})
			if err != nil {
				t.Fatal(err)
			}
			out := map[string]map[report.ColumnID]string{}
			if err := l.db.WithTenant(l.ctx, l.tid, func(ctx context.Context, tx store.Tx) error {
				_, err := reportsql.Exec(ctx, tx, q, 500, func(_ context.Context, rows []report.Row) error {
					for _, row := range rows {
						m := map[report.ColumnID]string{}
						for i, c := range cols {
							v := row.Cells[i].Tag() + ":" + string(row.Cells[i].DigestValue())
							m[c] = v[strings.Index(v, ":")+1:]
						}
						out[strings.ToLower(row.Key)] = m
					}
					return nil
				})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return out
		}

		users := res(inventory.DatasetUsers, "ou_path", "manager_guid", "has_manager")
		deepRow, rootRow := users[strings.ToLower(l.guidOf(t, deep))], users[strings.ToLower(l.guidOf(t, root))]
		if deepRow == nil || rootRow == nil {
			t.Fatalf("users missing from inventory.users: deep=%v root=%v", deepRow != nil, rootRow != nil)
		}
		if deepRow["ou_path"] != wantPath {
			t.Errorf("ou_path = %q, directory chain = %q", deepRow["ou_path"], wantPath)
		}
		if rootRow["ou_path"] != "" {
			t.Errorf("domain-root user ou_path = %q, want empty", rootRow["ou_path"])
		}
		if want := l.guidOf(t, boss); !strings.EqualFold(deepRow["manager_guid"], want) {
			t.Errorf("manager_guid = %q, directory manager GUID = %q", deepRow["manager_guid"], want)
		}
		if rootRow["manager_guid"] != "" && rootRow["has_manager"] != "false" {
			t.Errorf("user without a manager: %v", rootRow)
		}

		comps := res(inventory.DatasetComputers, "cluster_object")
		if got := comps[strings.ToLower(l.guidOf(t, clus))]["cluster_object"]; got != "true" {
			t.Errorf("cluster computer cluster_object = %q, want true", got)
		}
		if got := comps[strings.ToLower(l.guidOf(t, plain))]["cluster_object"]; got != "false" {
			t.Errorf("MSServerClusterMgmtAPI computer cluster_object = %q, want false", got)
		}
	})
}

// splitDN returns the value, escapes kept, of the first RDN of dn and the parent DN.
func splitDN(dn string) (val, parent string) {
	for i := 0; i < len(dn); i++ {
		switch dn[i] {
		case '\\':
			i++
		case ',':
			return unescapeRDNValue(dn[:i]), dn[i+1:]
		}
	}
	return unescapeRDNValue(dn), ""
}

func unescapeRDNValue(rdn string) string {
	_, v, _ := strings.Cut(rdn, "=")
	return v // the RDN value as the DN text spells it (RFC 4514 escapes kept), which is what ou_path joins
}
