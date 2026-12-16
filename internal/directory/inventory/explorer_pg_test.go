package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The Explorer port over the forest of tree_compile_test.go, on the migrated schema.

type explorerEnv struct {
	*env
	r     *inventory.ExplorerReader
	scope authz.ReadScope
}

func explorerSetup(t *testing.T, s *storetest.Server) explorerEnv {
	t.Helper()
	e := setup(t, s)
	e.forest(t)
	r, err := inventory.NewExplorerReader(e.catalog(t))
	if err != nil {
		t.Fatal(err)
	}
	return explorerEnv{env: e, r: r, scope: scopeSub(e.adA, nR, nX)}
}

func (x explorerEnv) in(t *testing.T, tid tenant.ID, fn func(ctx context.Context, tx store.Tx) error) error {
	t.Helper()
	return x.tx(t, tid, fn)
}

func (x explorerEnv) node(t *testing.T, tid tenant.ID, n int) (v inventory.ExplorerNodeView, err error) {
	t.Helper()
	err = x.in(t, tid, func(ctx context.Context, tx store.Tx) (err error) {
		v, err = x.r.Node(ctx, tx, tid, x.scope, "", tg(n))
		return err
	})
	return v, err
}

func (x explorerEnv) roots(t *testing.T, tid tenant.ID) (l inventory.ExplorerRootList) {
	t.Helper()
	if err := x.in(t, tid, func(ctx context.Context, tx store.Tx) (err error) {
		l, err = x.r.Roots(ctx, tx, tid, x.scope, "")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return l
}

func (x explorerEnv) children(t *testing.T, tid tenant.ID, parent int) (p inventory.ExplorerPage) {
	t.Helper()
	if err := x.in(t, tid, func(ctx context.Context, tx store.Tx) (err error) {
		p, err = x.r.Children(ctx, tx, tid, x.scope, inventory.ExplorerPageRequest{Connection: string(x.adA), Object: tg(parent), Limit: 100})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return p
}

func names(es []inventory.ExplorerEntry) []string {
	out := []string{}
	for _, e := range es {
		out = append(out, e.Name)
	}
	return out
}

func Test_explorer_hidden_ancestor_never_disclosed(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerSetup(t, s)
		t.Run("roots", func(t *testing.T) {
			l := x.roots(t, x.a)
			if !slices.Equal(names(l.Items), []string{"r"}) || l.Items[0].Parent != "" || !l.Items[0].HasChildren {
				t.Fatalf("%+v", l.Items)
			}
		})
		t.Run("node", func(t *testing.T) {
			v, err := x.node(t, x.a, nR)
			if err != nil || v.Node.Parent != "" || len(v.Path) != 0 {
				t.Fatalf("%+v %v", v, err)
			}
		})
		t.Run("path", func(t *testing.T) {
			v, err := x.node(t, x.a, nB1)
			want := []inventory.ExplorerPathItem{{Object: tg(nR), Name: "r"}, {Object: tg(nA1), Name: "a1"}}
			if err != nil || !slices.Equal(v.Path, want) {
				t.Fatalf("%+v %v", v.Path, err)
			}
		})
		t.Run("children", func(t *testing.T) {
			for _, e := range x.children(t, x.a, nR).Items {
				if e.Parent != tg(nR) {
					t.Fatalf("%+v", e)
				}
			}
			if p := x.children(t, x.a, nP); len(p.Items) != 0 || p.More {
				t.Fatalf("a hidden container has children: %+v", p)
			}
		})
	})
}

func Test_explorer_out_of_scope_child_never_returned(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerSetup(t, s)
		t.Run("children", func(t *testing.T) {
			if got := names(x.children(t, x.a, nR).Items); !slices.Equal(got, []string{"a1", "A2", "u3", "u4"}) {
				t.Fatalf("%v", got)
			}
		})
		t.Run("node", func(t *testing.T) {
			for _, n := range []int{nX, nX1} {
				if v, err := x.node(t, x.a, n); !errors.Is(err, inventory.ErrExplorerNotFound) || len(v.Path) != 0 {
					t.Fatalf("%d: %+v %v", n, v, err)
				}
			}
		})
		t.Run("path", func(t *testing.T) {
			v, err := x.node(t, x.a, nB1)
			if err != nil || len(v.Path) == 0 {
				t.Fatalf("%+v %v", v.Path, err)
			}
			for _, a := range v.Path {
				if a.Object == tg(nX) || a.Object == tg(nX1) {
					t.Fatalf("an out-of-scope object is on the path: %+v", v.Path)
				}
			}
		})
	})
}

func TestExplorerHiddenEqualsMissingInInventory(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerSetup(t, s)
		for _, n := range []int{nP, nX, nGone, nCloud, nFix, 999} {
			if _, err := x.node(t, x.a, n); err != inventory.ErrExplorerNotFound {
				t.Fatalf("%d: %v", n, err)
			}
		}
	})
}

// Roots then children reach exactly the objects written down from the picture. It is not yet checked against
// authz.Evaluator.AuthorizeRead over random forests (spec EX2).
func TestExplorerWalkReachesTheAdmittedObjects(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerSetup(t, s)
		var got []string
		queue := x.roots(t, x.a).Items
		for len(queue) > 0 {
			e := queue[0]
			queue = queue[1:]
			got = append(got, e.Name)
			if !e.IsContainer {
				continue
			}
			var n int
			for _, c := range []int{nR, nA1, nA2} {
				if tg(c) == e.Object {
					n = c
				}
			}
			queue = append(queue, x.children(t, x.a, n).Items...)
		}
		slices.Sort(got)
		if want := []string{"A2", "a1", "b1", "r", "u3", "u4"}; !slices.Equal(got, want) {
			t.Fatalf("got %v want %v", got, want)
		}
	})
}

// A domain head has kind 'other'; it is a container by its class, so a naming-context scope has it as root.
func TestExplorerDomainHeadIsARootByClass(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.insertTree(t, tnode{id: nD, kind: "other", class: "domainDNS", rdn: "DC=corp", nc: true, complete: true, connection: e.adA})
		r, err := inventory.NewExplorerReader(e.catalog(t))
		if err != nil {
			t.Fatal(err)
		}
		x := explorerEnv{env: e, r: r, scope: scopeSub(e.adA, nD)}
		if got := names(x.roots(t, x.a).Items); !slices.Equal(got, []string{"corp"}) {
			t.Fatalf("%v", got)
		}
	})
}

func TestExplorerUnclassifiedIsTier0(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerSetup(t, s)
		for _, e := range x.children(t, x.a, nR).Items {
			if !e.Tier0 {
				t.Fatalf("%s has no classifier result and reads as not tier0", e.Name)
			}
		}
	})
}

// Every row differs from the one that is not tier0 by one stored fact, so dropping any clause of the query
// turns its row false. A designation marks the whole connection, so it is checked last.
func TestExplorerTier0IsFalseOnlyForAFreshFalseCorrelation(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerSetup(t, s)
		otherEntra := x.conn(t, x.a, connection.KindEntraTenant, "")
		peer := 0
		correlate := func(n int, entra inventory.ConnectionID, state string, tier0, facts bool) {
			t.Helper()
			bases := []string{}
			if tier0 {
				bases = []string{"C1"}
			}
			var asOf any
			if facts {
				asOf = t1
			}
			peer++
			if err := x.exec(x.a, `INSERT INTO public.correlations (tenant_id, ad_connection_id, ad_object_guid, entra_connection_id, entra_object_guid,
				match, ad_sid, state, ad_tier0, ad_tier0_bases, facts_as_of)
				VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5::uuid, 'sid', $6, $7, $8, $9, $10)`,
				x.a.String(), string(x.adA), tg(n), string(entra), tg(500+peer), sid, state, tier0, bases, asOf); err != nil {
				t.Fatalf("correlate %d: %v", n, err)
			}
		}
		cases := []struct {
			name  string
			n     int
			tier0 bool
			seed  func(n int)
		}{
			{"fresh false correlation", 101, false, func(n int) { correlate(n, x.enA, "broken", false, true) }},
			{"and a verdict", 102, true, func(n int) {
				correlate(n, x.enA, "broken", false, true)
				if err := x.exec(x.a, `INSERT INTO public.tier0_verdicts (tenant_id, connection_id, object_guid, bases, verification_id, as_of)
					VALUES ($1::uuid, $2::uuid, $3::uuid, ARRAY['C1'], $4::uuid, now())`, x.a.String(), string(x.adA), tg(n), tg(900)); err != nil {
					t.Fatal(err)
				}
			}},
			{"and a second correlation with ad_tier0", 103, true, func(n int) {
				correlate(n, x.enA, "broken", false, true)
				correlate(n, otherEntra, "broken", true, true)
			}},
			{"correlation without facts_as_of", 104, true, func(n int) { correlate(n, x.enA, "broken", false, false) }},
			{"removed correlation", 105, true, func(n int) { correlate(n, x.enA, "removed", false, true) }},
		}
		for _, c := range cases {
			x.insertTree(t, tnode{id: c.n, parent: nR, anc: []int{nR, nP, nD}, kind: "user", rdn: fmt.Sprintf("cn=t%d", c.n), nc: true, complete: true, connection: x.adA})
			c.seed(c.n)
		}
		tier0 := func(n int) bool {
			t.Helper()
			v, err := x.node(t, x.a, n)
			if err != nil {
				t.Fatalf("%d: %v", n, err)
			}
			return v.Node.Tier0
		}
		for _, c := range cases {
			if got := tier0(c.n); got != c.tier0 {
				t.Errorf("%s: tier0 = %v", c.name, got)
			}
		}
		if err := x.exec(x.a, `INSERT INTO public.tier0_designations (tenant_id, connection_id, object_guid) VALUES ($1::uuid, $2::uuid, $3::uuid)`,
			x.a.String(), string(x.adA), tg(nU3)); err != nil {
			t.Fatal(err)
		}
		if !tier0(101) {
			t.Error("a designation in the connection: the correlated object reads as not tier0")
		}
	})
}

func TestExplorerCrossTenantEmpty(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		x := explorerSetup(t, s)
		if l := x.roots(t, x.b); len(l.Items) != 0 {
			t.Fatalf("%+v", l)
		}
		if _, err := x.node(t, x.b, nR); !errors.Is(err, inventory.ErrExplorerNotFound) {
			t.Fatal(err)
		}
		if p := x.children(t, x.b, nR); len(p.Items) != 0 {
			t.Fatalf("%+v", p)
		}
	})
}

func TestExplorerProbeClamped(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		cq, err := reportsql.CompileTree(e.treeSource(t), reportsql.TreeQuery{Op: reportsql.TreeRoots, Probe: 1 << 30, Scope: scopeSub(e.adA, nR)})
		if err != nil {
			t.Fatal(err)
		}
		_, args := cq.Statement()
		if slices.Contains(args, any(1<<30)) || !slices.Contains(args, any(reportsql.MaxTreeProbe)) {
			t.Fatalf("probe not clamped: %v", args)
		}
	})
}
