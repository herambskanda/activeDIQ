package inventory_test

import (
	"context"
	"errors"
	"slices"
	"testing"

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
		t.Run("node and path", func(t *testing.T) {
			for _, n := range []int{nX, nX1} {
				if v, err := x.node(t, x.a, n); !errors.Is(err, inventory.ErrExplorerNotFound) || len(v.Path) != 0 {
					t.Fatalf("%d: %+v %v", n, v, err)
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
