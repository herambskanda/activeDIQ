//go:build lab

package server

// T-1030 (AC-06, T-0957 AC2) on the Samba lab: the first sync fills the inventory from the lab (no test-seeded
// object), then the shipped users report (usr-01) is compiled with a ReadScope of ONE OU's subtree and run
// through reportsql.Compile/Exec/Count. Rows and count must equal a direct LDAPS subtree search of that OU
// over a separate session, and nothing outside the OU (other OUs, the rest of the domain) may be returned.
// A scope on a connection that is not the lab's must return nothing.

import (
	"bytes"
	"context"
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/testlab"
)

// ldapGUIDs lists the objectGUIDs (canonical text) of the entries under base matching f, by direct LDAPS.
func ldapGUIDs(t *testing.T, sess *ad.Session, base dn.ObjectRef, f ldapfilter.Filter) []string {
	t.Helper()
	var out []string
	err := sess.Search(context.Background(), ad.SearchRequest{Base: base, Scope: ad.ScopeSubtree, Filter: f, Attributes: []string{"objectGUID"}},
		func(e *ad.Entry) error {
			g, err := e.GUID()
			if err != nil {
				return err
			}
			out = append(out, g.String())
			return nil
		})
	if err != nil {
		t.Fatalf("direct LDAP search: code %s", ad.CodeOf(err))
	}
	sort.Strings(out)
	return out
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestLabScopedReportEqualsDirectLDAPCountOfTheOU(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		le := testlab.Load(t)
		d := s.NewDatabase(t)
		d.Migrate(t)
		db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		t.Cleanup(cancel)

		env := envOf(map[string]string{"LAB_LDAPS_PORT": le.Port, "LAB_SVC_PASSWORD": le.Values["LAB_SVC_PASSWORD"], "LAB_CA": le.CAPath})
		conns := connection.NewRegistry(db)
		var next client.ConnectorSource
		src, seed, closeFn, err := labBootstrap(ctx, env, next)
		if err != nil {
			t.Fatalf("labBootstrap: %v", err)
		}
		t.Cleanup(closeFn)
		kek, err := keys.NewLocalProvider("test-kek", secret.FromBytes(bytes.Repeat([]byte{7}, 32)))
		if err != nil {
			t.Fatal(err)
		}
		ch := audit.NewChainer(db)
		jreg := jobs.NewRegistry()
		tid, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jreg)
		if err != nil {
			t.Fatal(err)
		}
		vopts, err := verifyOptions(src)
		if err != nil {
			t.Fatal(err)
		}
		sk, err := buildSync(db, conns, src, jreg, "node-1", time.Hour, 0)
		if err != nil {
			t.Fatal(err)
		}
		svc, err := connection.NewService(conns, client.New(vopts...), ch, connection.WithActivationHook(sk.Jobs))
		if err != nil {
			t.Fatal(err)
		}
		_, host, err := bootReport(ctx, capability.NewSet(), directoryServices(db), owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		rdef, rds, sqlDS, err := usersReport(ctx, db, tid, host)
		if err != nil {
			t.Fatal(err)
		}

		// The first sync fills the inventory from the lab; nothing is inserted by test code.
		if err := seed(ctx, conns, svc, tid); err != nil {
			t.Fatalf("seed: %v", err)
		}
		var offered []jobs.KindLease
		for _, kl := range jreg.TenantLeases() {
			if kl.Kind == dsync.JobFull {
				offered = append(offered, kl)
			}
		}
		cl, err := jobs.Claim(ctx, db, offered, 20)
		if err != nil || len(cl) != 1 {
			t.Fatalf("claim sync.full: %d %v", len(cl), err)
		}
		if res, err := jobs.NewRunner(db, jreg).Execute(ctx, cl[0]); err != nil || res != jobs.Completed {
			t.Fatalf("sync.full: %v %v", res, err)
		}
		all, err := conns.List(ctx, tid, false)
		if err != nil || len(all) != 1 {
			t.Fatalf("connections: %v %v", all, err)
		}
		connID, _ := authz.ParseObjectID(string(all[0].ID))

		// Direct LDAP side: choose the OU holding the most users while leaving some users outside it.
		sess := openCountSession(t, ctx, le, le.CAPath)
		oc, _ := ldapfilter.ParseAttrName("objectClass", ad.DefaultSchema())
		cls := func(c string) ldapfilter.Filter { return ldapfilter.Eq(oc, ldapfilter.String(c)) }
		users := ldapfilter.And(cls("user"), ldapfilter.Not(cls("computer")))
		domainUsers := ldapGUIDs(t, sess.s, sess.base, users)

		type ouInfo struct {
			ref  dn.ObjectRef
			name string
			guid string
			n    int
		}
		var ous []ouInfo
		err = sess.s.Search(ctx, ad.SearchRequest{Base: sess.base, Scope: ad.ScopeSubtree, Filter: cls("organizationalUnit"), Attributes: []string{"objectGUID"}},
			func(e *ad.Entry) error {
				g, err := e.GUID()
				if err != nil {
					return err
				}
				ref, err := dn.ParseObjectRef(e.DN)
				if err != nil {
					return err
				}
				ous = append(ous, ouInfo{ref: ref, name: e.DN, guid: g.String()})
				return nil
			})
		if err != nil {
			t.Fatalf("list OUs: code %s", ad.CodeOf(err))
		}
		// Two OUs: the one holding the most users (a nested tree) and the smallest non-empty one, so the
		// exclusion of thousands of in-domain users outside the OU is exercised as well as a near-whole scope.
		big, small := -1, -1
		for i := range ous {
			ous[i].n = len(ldapGUIDs(t, sess.s, ous[i].ref, users))
			if ous[i].n == 0 || ous[i].n >= len(domainUsers) {
				continue
			}
			if big < 0 || ous[i].n > ous[big].n {
				big = i
			}
			if small < 0 || ous[i].n < ous[small].n {
				small = i
			}
		}
		if big < 0 {
			t.Fatalf("the lab has no OU holding some but not all of its %d users", len(domainUsers))
		}
		picks := []ouInfo{ous[big]}
		if small != big {
			picks = append(picks, ous[small])
		}
		if len(picks) < 2 {
			t.Fatalf("the lab needs two OUs with different user counts to prove exclusion, found %v", ous)
		}

		runScoped := func(conn, root authz.ObjectID) (rows []report.Row, count int64) {
			t.Helper()
			scope := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: conn, Root: root}}})
			q, err := report.Resolve(rdef, "all", report.RunParams{}, rds)
			if err != nil {
				t.Fatal(err)
			}
			in := reportsql.Inputs{Now: time.Now().UTC()}
			rq, err := reportsql.Compile(q, sqlDS, scope, in)
			if err != nil {
				t.Fatal(err)
			}
			cq, err := reportsql.CompileCount(q, sqlDS, scope, in)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
				if _, err := reportsql.Exec(ctx, tx, rq, 500, func(_ context.Context, b []report.Row) error {
					rows = append(rows, b...)
					return nil
				}); err != nil {
					return err
				}
				count, err = reportsql.Count(ctx, tx, cq)
				return err
			}); err != nil {
				t.Fatalf("run: %v", err)
			}
			return rows, count
		}

		for _, ou := range picks {
			ou := ou
			want := ldapGUIDs(t, sess.s, ou.ref, users)
			outside := len(domainUsers) - len(want)
			t.Logf("scoped OU %s: direct LDAP subtree users=%d; domain users=%d; outside the OU=%d", ou.name, len(want), len(domainUsers), outside)
			ouID, err := authz.ParseObjectID(ou.guid)
			if err != nil {
				t.Fatal(err)
			}
			rows, count := runScoped(connID, ouID)
			var got []string
			for _, r := range rows {
				g, err := guid.Parse(r.Key)
				if err != nil {
					t.Fatalf("row key %q is not a GUID: %v", r.Key, err)
				}
				got = append(got, g.String())
			}
			sort.Strings(got)
			t.Logf("compiled report: rows=%d count=%d; direct LDAP subtree count=%d", len(got), count, len(want))
			if count != int64(len(want)) || int64(len(got)) != count {
				t.Fatalf("count %d, rows %d, direct LDAP count %d: they must all be equal", count, len(got), len(want))
			}
			if !sameSet(got, want) {
				t.Fatalf("the report rows are not the OU users: %d rows, %d LDAP entries, same size but different objects", len(got), len(want))
			}
			if outside == 0 || len(got) >= len(domainUsers) {
				t.Fatalf("nothing outside the OU was available to be excluded")
			}

			// A scope rooted at the same OU on a connection that is not the lab's returns nothing.
			other := connID
			other[15] ^= 0xff
			if rows, n := runScoped(other, ouID); len(rows) != 0 || n != 0 {
				t.Fatalf("a scope on another connection returned rows=%d count=%d", len(rows), n)
			}
		}
	})
}

// usersReport resolves the users report over the sealed host's inventory.users dataset and the live schema:
// the same columns and the all-rows preset as the shipped usr-01 (the compose layer may not import a module,
// so the definition is declared here; the scope under test is applied by reportsql, not by the definition).
func usersReport(ctx context.Context, db *store.DB, tid tenant.ID, host *report.Host) (report.Definition, report.Dataset, reportsql.Dataset, error) {
	var ds []report.Dataset
	for _, id := range host.Datasets() {
		d, _ := host.Dataset(id)
		ds = append(ds, d)
	}
	var sc reportsql.Schema
	if err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		var err error
		sc, err = reportsql.CatalogSchema(ctx, tx)
		return err
	}); err != nil {
		return report.Definition{}, report.Dataset{}, reportsql.Dataset{}, err
	}
	reg, err := reportsql.NewRegistry(reportsql.Options{Schema: sc, SecretKey: inventory.SecretKey}, ds...)
	if err != nil {
		return report.Definition{}, report.Dataset{}, reportsql.Dataset{}, fmt.Errorf("report datasets: %w", err)
	}
	const dsID report.DatasetID = "inventory.users"
	rd, ok := host.Dataset(dsID)
	if !ok {
		return report.Definition{}, report.Dataset{}, reportsql.Dataset{}, fmt.Errorf("dataset %s is not registered", dsID)
	}
	sd, ok := reg.Dataset(dsID)
	if !ok {
		return report.Definition{}, report.Dataset{}, reportsql.Dataset{}, fmt.Errorf("dataset %s is not in the SQL registry", dsID)
	}
	def := report.Definition{
		ID: "usr-01", Version: 1, Category: report.CategoryUsers, Title: "Users", Dataset: dsID,
		Columns: []report.ColumnID{"display_name", "sam_account_name", "dn"},
		Sort:    []report.SortKey{{Column: "display_name", Dir: report.Asc}},
		Presets: []report.Preset{{ID: "all", Names: []string{"All Users"}}},
	}
	if err := def.ValidateAgainst(rd); err != nil {
		return report.Definition{}, report.Dataset{}, reportsql.Dataset{}, err
	}
	return def, rd, sd, nil
}
