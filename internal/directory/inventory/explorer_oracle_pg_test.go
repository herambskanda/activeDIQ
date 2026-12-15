package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// The bound behaviour tests EX2, EX4 and EX5 of spec ad-explorer-read-api.md section 10.

// exSeeds is the number of random worlds of EX2 per PostgreSQL version.
var exSeeds = scaled(80, 20)

const exScopes = 4

// RDNs repeat within a parent and differ only in case, so page boundaries fall inside equal sort keys.
var (
	exOUNames   = []string{`OU=a`, `OU=A`, `OU=b`, `OU=Sales\, EMEA`, `OU=\#1`, `OU=a\+b`, `OU=\ lead`, `OU=Ünï`, `OU=q\"x`}
	exUserNames = []string{`CN=a`, `CN=A`, `CN=b`, `CN=Smith\, Pat`, `CN=\#2`, `CN=x\+y`, `CN=trail\ `, `CN=ü`, `CN=q\"y`}
)

func exObs(w *rpWorld, i int) inventory.Observation {
	o := w.obs(i)
	switch {
	case w.nodes[i].parent < 0:
		o.RDN = `DC=corp`
	case w.nodes[i].ou:
		o.RDN = exOUNames[i%len(exOUNames)]
	default:
		o.RDN = exUserNames[i%len(exUserNames)]
	}
	return o
}

// exNonLive are the states an AD row can leave "live" for.
var exNonLive = []inventory.ObjectState{inventory.ObjDeleted, inventory.ObjRecycled, inventory.ObjPurged,
	inventory.ObjOutOfScope, inventory.ObjSoftDeleted}

type exPort struct {
	*env
	r     *inventory.ExplorerReader
	scope authz.ReadScope
}

func exReader(t *testing.T, e *env) *inventory.ExplorerReader {
	t.Helper()
	r, err := inventory.NewExplorerReader(e.catalog(t))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func (x exPort) roots(t *testing.T, conn string) inventory.ExplorerRootList {
	t.Helper()
	var l inventory.ExplorerRootList
	if err := x.tx(t, x.a, func(ctx context.Context, tx store.Tx) (err error) {
		l, err = x.r.Roots(ctx, tx, x.a, x.scope, conn)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return l
}

func (x exPort) page(t *testing.T, req inventory.ExplorerPageRequest) inventory.ExplorerPage {
	t.Helper()
	var p inventory.ExplorerPage
	if err := x.tx(t, x.a, func(ctx context.Context, tx store.Tx) (err error) {
		p, err = x.r.Children(ctx, tx, x.a, x.scope, req)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return p
}

// drain follows the cursor from req to the end and returns every row. more than max pages is a failure.
func (x exPort) drain(t *testing.T, req inventory.ExplorerPageRequest, max int) (out []inventory.ExplorerEntry, pages int) {
	t.Helper()
	for pages = 1; pages <= max; pages++ {
		p := x.page(t, req)
		out = append(out, p.Items...)
		if !p.More {
			return out, pages
		}
		if p.Next == nil {
			t.Fatalf("more without a position: %+v", req)
		}
		req.After = p.Next
	}
	t.Fatalf("the cursor does not end within %d pages: %+v", max, req)
	return nil, 0
}

func (x exPort) node(t *testing.T, conn, object string) (inventory.ExplorerNodeView, error) {
	t.Helper()
	var v inventory.ExplorerNodeView
	err := x.tx(t, x.a, func(ctx context.Context, tx store.Tx) (err error) {
		v, err = x.r.Node(ctx, tx, x.a, x.scope, conn, object)
		return err
	})
	return v, err
}

func exGUIDs(es []inventory.ExplorerEntry) []string {
	out := []string{}
	for _, e := range es {
		out = append(out, e.Object)
	}
	slices.Sort(out)
	return out
}

// exOracle is what AuthorizeRead says a walk reaches. A row is visible when it is live and admitted. A visible
// container is a root when it has no parent, or its parent is live and not admitted (spec X4). A visible row
// is reachable when it is a root or its parent is reachable: a row under a parent that is not live is not.
type exOracle struct{ visible, root, reach []bool }

func exJudge(w *rpWorld, sc rpScope, now time.Time, live []bool) exOracle {
	n := len(w.nodes)
	o := exOracle{visible: make([]bool, n), root: make([]bool, n), reach: make([]bool, n)}
	admitted := make([]bool, n)
	for i := range w.nodes {
		admitted[i] = w.admits(sc, now, i)
		o.visible[i] = live[i] && admitted[i]
	}
	for i, nd := range w.nodes {
		p := nd.parent
		o.root[i] = o.visible[i] && nd.ou && (p < 0 || live[p] && !admitted[p])
	}
	var reach func(i int) bool
	reach = func(i int) bool {
		p := w.nodes[i].parent
		return o.visible[i] && (o.root[i] || p >= 0 && reach(p))
	}
	for i := range w.nodes {
		o.reach[i] = reach(i)
	}
	return o
}

// EX2: over random forests (with moves through the writer, injected non-live and incomplete rows) and random
// scopes, a walk from roots through children reaches exactly what the read oracle admits, and the pages of
// every parent union to its admitted children, with no duplicate and none missing.
func Test_explorer_walk_matches_read_oracle(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		conns := [2]inventory.ConnectionID{
			e.conn(t, e.a, connection.KindADForest, connection.TransportLDAPS),
			e.conn(t, e.a, connection.KindADForest, connection.TransportLDAPS),
		}
		reader := exReader(t, e)
		clock := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
		now := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
		var reached, moved, nonLive, incomplete, paged, lowRoots, unreachable int
		for seed := 0; seed < exSeeds; seed++ {
			r := rand.New(rand.NewPCG(uint64(seed), 0x45583200)) // "EX2"
			// Page sizes have their own stream, so worlds and scopes do not depend on what the database answers.
			pr := rand.New(rand.NewPCG(uint64(seed), 0x70616765))
			w := rpBuild(r, seed)
			index := map[string]int{}
			for i, n := range w.nodes {
				index[n.guid] = i
			}
			for c := range conns {
				w.ids[c] = rpID(string(conns[c]))
				var obs []inventory.Observation
				for i, n := range w.nodes {
					if n.conn == c {
						obs = append(obs, exObs(w, i))
					}
				}
				clock = clock.Add(time.Minute)
				if _, err := e.populate(t, conns[c], clock, obs...); err != nil {
					t.Fatalf("seed %d: populate: %v", seed, err)
				}
			}
			for k := r.IntN(6); k > 0; k-- {
				m, ok := w.rpMove(r)
				if !ok {
					continue
				}
				moved++
				clock = clock.Add(time.Minute)
				if _, err := e.populate(t, conns[w.nodes[m].conn], clock, exObs(w, m)); err != nil {
					t.Fatalf("seed %d: move: %v", seed, err)
				}
			}
			w.stored = map[string]row{}
			for c := range conns {
				for g, rw := range e.rows(t, e.a, conns[c]) {
					w.stored[g] = rw
				}
			}
			for i, n := range w.nodes {
				got, ok := w.stored[n.guid]
				if !ok || !got.Complete || !slices.Equal(got.Ancestry, w.chain(i)) {
					t.Fatalf("seed %d: stored row of node %d = %+v (found %v), model chain %v", seed, i, got, ok, w.chain(i))
				}
			}
			live := make([]bool, len(w.nodes))
			for i := range live {
				live[i] = true
			}
			// Injected states the writer reaches only over longer histories: a row that left "live", and a row
			// mid-repair. Run as the tenant, because row-level security is forced.
			inject := func(sql string, args ...any) {
				t.Helper()
				if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
					tag, err := tx.Exec(ctx, sql, args...)
					if err == nil && tag.RowsAffected() != 1 {
						err = fmt.Errorf("%d rows updated", tag.RowsAffected())
					}
					return err
				}); err != nil {
					t.Fatalf("seed %d: inject: %v", seed, err)
				}
			}
			if r.IntN(100) < 40 {
				for k := 1 + r.IntN(3); k > 0; k-- {
					i := r.IntN(len(w.nodes))
					inject(`UPDATE public.directory_objects SET state = $2 WHERE object_guid = $1::uuid`,
						w.nodes[i].guid, string(exNonLive[r.IntN(len(exNonLive))]))
					live[i] = false
					nonLive++
				}
			}
			if r.IntN(100) < 25 {
				i := r.IntN(len(w.nodes))
				inject(`UPDATE public.directory_objects SET ancestry_complete = false WHERE object_guid = $1::uuid`, w.nodes[i].guid)
				rw := w.stored[w.nodes[i].guid]
				rw.Complete = false
				w.stored[w.nodes[i].guid] = rw
				incomplete++
			}

			for k := 0; k < exScopes; k++ {
				sc := w.genScope(r)
				x := exPort{env: e, r: reader, scope: w.readScope(sc)}
				o := exJudge(w, sc, now, live)
				where := func() string { return fmt.Sprintf("seed %d scope %d (%s)", seed, k, sc) }
				hasChild := func(i int) bool {
					for j, n := range w.nodes {
						if n.parent == i && o.visible[j] {
							return true
						}
					}
					return false
				}
				check := func(got inventory.ExplorerEntry, parent string) int {
					t.Helper()
					i, ok := index[got.Object]
					if !ok || !o.visible[i] {
						t.Fatalf("%s: returned a row the oracle refuses: %+v", where(), got)
					}
					if got.Connection != string(conns[w.nodes[i].conn]) || got.Parent != parent ||
						got.IsContainer != w.nodes[i].ou || w.nodes[i].ou && got.HasChildren != hasChild(i) {
						t.Fatalf("%s: node %d listed under %q as %+v", where(), i, parent, got)
					}
					return i
				}

				// Roots, over every connection and one at a time.
				all := x.roots(t, "")
				var perConn []inventory.ExplorerEntry
				for c := range conns {
					perConn = append(perConn, x.roots(t, string(conns[c])).Items...)
				}
				var wantRoots []string
				for i, n := range w.nodes {
					if o.root[i] {
						wantRoots = append(wantRoots, n.guid)
						if n.parent >= 0 {
							lowRoots++
						}
					}
				}
				slices.Sort(wantRoots)
				if all.More || !slices.Equal(exGUIDs(all.Items), wantRoots) || !slices.Equal(exGUIDs(perConn), wantRoots) {
					t.Fatalf("%s: roots %v (per connection %v, more %v), want %v", where(), exGUIDs(all.Items), exGUIDs(perConn), all.More, wantRoots)
				}

				// The walk.
				seen := map[string]bool{}
				var queue []inventory.ExplorerEntry
				visit := func(es []inventory.ExplorerEntry, parent string) {
					t.Helper()
					for _, got := range es {
						check(got, parent)
						if seen[got.Object] {
							t.Fatalf("%s: %s reached twice", where(), got.Object)
						}
						seen[got.Object] = true
						queue = append(queue, got)
					}
				}
				visit(all.Items, "")
				for len(queue) > 0 {
					p := queue[0]
					queue = queue[1:]
					if !p.IsContainer {
						continue
					}
					kids, pages := x.drain(t, inventory.ExplorerPageRequest{Connection: p.Connection, Object: p.Object, Limit: 1 + pr.IntN(4)}, len(w.nodes)+1)
					if pages > 1 {
						paged++
					}
					visit(kids, p.Object)
				}
				var want, got []string
				for i, n := range w.nodes {
					if o.reach[i] {
						want = append(want, n.guid)
					} else if o.visible[i] {
						unreachable++
					}
				}
				for g := range seen {
					got = append(got, g)
				}
				slices.Sort(want)
				slices.Sort(got)
				if !slices.Equal(got, want) {
					t.Fatalf("%s: walk missed %v, added %v", where(), diff(want, got), diff(got, want))
				}
				reached += len(want)

				// Every parent, hidden ones included: its pages union to its admitted children, or to nothing.
				for i, n := range w.nodes {
					// An orphan (its parent is not live) is never returned, so it lists nothing either (spec EX5).
					placed := n.parent < 0 || live[n.parent]
					for _, containers := range []bool{false, true} {
						if containers && !n.ou {
							continue
						}
						var wantKids []string
						for j, c := range w.nodes {
							if o.visible[i] && placed && c.parent == i && o.visible[j] && (!containers || c.ou) {
								wantKids = append(wantKids, c.guid)
							}
						}
						slices.Sort(wantKids)
						kids, _ := x.drain(t, inventory.ExplorerPageRequest{Connection: string(conns[n.conn]), Object: n.guid,
							ContainersOnly: containers, Limit: 1 + pr.IntN(4)}, len(w.nodes)+1)
						for _, kid := range kids {
							check(kid, n.guid)
						}
						// exGUIDs keeps repeats, so a duplicate across pages is a difference here.
						if !slices.Equal(exGUIDs(kids), append([]string{}, wantKids...)) {
							t.Fatalf("%s: children of node %d (containers %v) = %v, want %v", where(), i, containers, exGUIDs(kids), wantKids)
						}
					}
				}
			}
		}
		t.Logf("%d worlds, %d moves, %d non-live, %d incomplete, %d rows reached, %d paged walks, %d roots below a head, %d admitted rows unreachable",
			exSeeds, moved, nonLive, incomplete, reached, paged, lowRoots, unreachable)
		if moved == 0 || nonLive == 0 || incomplete == 0 || reached == 0 || paged == 0 || lowRoots == 0 || unreachable == 0 {
			t.Fatal("the generator is degenerate: a case above did not occur")
		}
	})
}

// EX4: a move between two pages yields no row under the wrong parent, no child under both parents and no
// descendant with a stale name path; after repair the subtree is under the new parent only. The moves go
// through the inventory writer.
func Test_explorer_move_in_flight(t *testing.T) {
	const (
		head, src, dst, first, team, last, inner, deep = 1, 2, 3, 4, 5, 6, 7, 8
		u1, u2, early, late                            = 9, 10, 11, 12
	)
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ob := func(n int, rdn string, chain ...int) inventory.Observation {
			o := inventory.Observation{Object: inventory.GUID(tg(n)), NC: inventory.GUID(tg(head)), RDN: rdn,
				Kind: inventory.KindOU, Class: "organizationalUnit", State: inventory.ObjLive}
			switch {
			case len(chain) == 0:
				o.Kind, o.Class = inventory.KindOther, "domainDNS"
			case rdn[0] == 'C':
				o.Kind, o.Class = inventory.KindUser, "user"
			}
			if len(chain) > 0 {
				o.Parent = inventory.GUID(tg(chain[0]))
			}
			for _, a := range chain {
				o.Ancestry = append(o.Ancestry, inventory.GUID(tg(a)))
			}
			return o
		}
		at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
		apply := func(obs ...inventory.Observation) {
			t.Helper()
			at = at.Add(time.Minute)
			if _, err := e.populate(t, e.adA, at, obs...); err != nil {
				t.Fatal(err)
			}
		}
		apply(ob(head, `DC=corp`), ob(src, `OU=src`, head), ob(dst, `OU=dst`, head),
			ob(first, `OU=a-first`, src, head), ob(team, `OU=b-team`, src, head), ob(last, `OU=c-last`, src, head),
			ob(inner, `OU=inner`, team, src, head), ob(deep, `CN=deep`, inner, team, src, head),
			ob(u1, `CN=u1`, src, head), ob(u2, `CN=u2`, src, head),
			ob(early, `OU=0-early`, dst, head), ob(late, `CN=zz-late`, dst, head))

		c := rpID(string(e.adA))
		term := func(root int) authz.ScopeTerm {
			return authz.ScopeTerm{Kind: authz.TermSubtree, Connection: c, Root: rpID(tg(root))}
		}
		reader := exReader(t, e)
		port := func(roots ...int) exPort {
			g := authz.ScopeGrant{}
			for _, n := range roots {
				g.Include = append(g.Include, term(n))
			}
			return exPort{env: e, r: reader, scope: authztest.ReadScope(g)}
		}
		both, srcOnly := port(src, dst), port(src)
		req := func(parent, limit int) inventory.ExplorerPageRequest {
			return inventory.ExplorerPageRequest{Connection: string(e.adA), Object: tg(parent), Limit: limit}
		}
		list := func(x exPort, parent int) []string {
			t.Helper()
			es, _ := x.drain(t, req(parent, 2), 10)
			for _, got := range es {
				if got.Parent != tg(parent) {
					t.Fatalf("a row under the wrong parent: listed under %d, parent %s: %+v", parent, got.Parent, got)
				}
			}
			return names(es)
		}
		path := func(x exPort, n int) []string {
			t.Helper()
			v, err := x.node(t, string(e.adA), tg(n))
			if err != nil {
				t.Fatalf("node %d: %v", n, err)
			}
			out := []string{}
			for _, p := range v.Path {
				out = append(out, p.Name)
			}
			return out
		}

		p1 := both.page(t, req(src, 2))
		if got := names(p1.Items); !slices.Equal(got, []string{"a-first", "b-team"}) || !p1.More || p1.Next == nil {
			t.Fatalf("page 1: %v more=%v", got, p1.More)
		}
		if got := path(both, deep); !slices.Equal(got, []string{"src", "b-team", "inner"}) {
			t.Fatalf("path before: %v", got)
		}

		// The writer's transaction is held open: a read on another connection sees the whole old state.
		at = at.Add(time.Minute)
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			if _, err := pop.Populate(ctx, tx, e.adA, at, []inventory.Observation{ob(team, `OU=renamed-team`, dst, head)}); err != nil {
				return err
			}
			if got := list(both, src); !slices.Equal(got, []string{"a-first", "b-team", "c-last", "u1", "u2"}) {
				t.Errorf("uncommitted move, source: %v", got)
			}
			if got := path(both, deep); !slices.Equal(got, []string{"src", "b-team", "inner"}) {
				t.Errorf("uncommitted move, path: %v", got)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// A row not yet read moves away; one row moves in before the cursor and one after it.
		apply(ob(last, `OU=c-last`, dst, head))
		apply(ob(early, `OU=0-early`, src, head))
		apply(ob(late, `CN=zz-late`, src, head))

		rest := req(src, 2)
		rest.After = p1.Next
		p2, _ := both.drain(t, rest, 10)
		for _, got := range p2 {
			if got.Parent != tg(src) {
				t.Fatalf("page 2 holds a row of another parent: %+v", got)
			}
		}
		if got := names(p2); !slices.Equal(got, []string{"u1", "u2", "zz-late"}) {
			t.Fatalf("page 2: %v", got)
		}
		underSrc, underDst := list(both, src), list(both, dst)
		if !slices.Equal(underSrc, []string{"0-early", "a-first", "u1", "u2", "zz-late"}) ||
			!slices.Equal(underDst, []string{"c-last", "renamed-team"}) {
			t.Fatalf("source %v destination %v", underSrc, underDst)
		}
		if got := path(both, deep); !slices.Equal(got, []string{"dst", "renamed-team", "inner"}) {
			t.Fatalf("a stale name path after the move: %v", got)
		}
		// A caller scoped to the old parent alone loses the subtree and learns nothing of where it went.
		for _, n := range []int{team, inner, deep} {
			if v, err := srcOnly.node(t, string(e.adA), tg(n)); !errors.Is(err, inventory.ErrExplorerNotFound) {
				t.Fatalf("moved out of scope, node %d: %+v %v", n, v, err)
			}
		}
		if got := list(srcOnly, team); len(got) != 0 {
			t.Fatalf("moved out of scope, children: %v", got)
		}

		// Mid-repair (injected: the writer commits a move and its rewrite together unless it is over budget):
		// the rows are in no ancestry scope, and are never shown under the old parent.
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			tag, err := tx.Exec(ctx, `UPDATE public.directory_objects SET ancestry_complete = false WHERE object_guid = ANY($1::uuid[])`,
				[]string{tg(inner), tg(deep)})
			if err == nil && tag.RowsAffected() != 2 {
				err = fmt.Errorf("%d rows updated", tag.RowsAffected())
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if got := list(both, team); len(got) != 0 {
			t.Fatalf("mid-repair rows are listed: %v", got)
		}
		if _, err := both.node(t, string(e.adA), tg(deep)); !errors.Is(err, inventory.ErrExplorerNotFound) {
			t.Fatalf("mid-repair descendant: %v", err)
		}
		// Repair through the writer: the parent is observed again and the rows below follow.
		apply(ob(inner, `OU=inner`, team, dst, head))
		if got := list(both, team); !slices.Equal(got, []string{"inner"}) {
			t.Fatalf("after repair: %v", got)
		}
		if got := path(both, deep); !slices.Equal(got, []string{"dst", "renamed-team", "inner"}) {
			t.Fatalf("after repair, path: %v", got)
		}
		for _, n := range list(both, src) {
			if n == "b-team" || n == "renamed-team" || n == "c-last" {
				t.Fatalf("a moved child is still under the old parent: %s", n)
			}
		}
	})
}

// EX5: no deleted, recycled, purged, soft_deleted or out_of_scope row, no Entra row and no orphan (parent not
// live or missing) is ever returned or becomes a root. The rows are written straight into the table, and the
// scope admits every one of them, so only the row filter can keep it out.
//
//	D (head)
//	└ P  ou, hidden
//	  ├ r   ou, admitted ── ok ou (its only children are dead), u user, and per bad state a container and a leaf
//	  ├ ctl ou, admitted (the control: a root)
//	  ├ per bad state: a container in that state ── an orphan ou and an orphan user, both live
//	  └ (missing parent 999) ── an orphan ou marked complete, and one as the writer stores it, incomplete
func Test_explorer_only_live_AD_rows(t *testing.T) {
	const (
		head, p, r, ok, u, ctl, cloud, noNC, lost, lostOpen = 1, 2, 3, 4, 5, 6, 7, 8, 9, 10
		missing                                             = 999
	)
	bad := []string{"deleted", "recycled", "purged", "soft_deleted", "out_of_scope"}
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		add := func(id, parent int, kind, rdn, state string, anc ...int) {
			e.insertTree(t, tnode{id: id, parent: parent, anc: anc, kind: kind, rdn: rdn, state: state, nc: true, complete: true, connection: e.adA})
		}
		e.insertTree(t, tnode{id: head, kind: "container", rdn: "dc=d", nc: true, complete: true, connection: e.adA})
		add(p, head, "ou", "ou=p", "", head)
		add(r, p, "ou", "ou=r", "", p, head)
		add(ok, r, "ou", "ou=ok", "", r, p, head)
		add(u, r, "user", "cn=u", "", r, p, head)
		add(ctl, p, "ou", "ou=ctl", "", p, head)
		// lost is complete, so the scope admits it and only the missing-parent rule keeps it out, of the roots
		// and by GUID. lostOpen is how the writer stores it, incomplete, which the scope refuses on its own.
		add(lost, missing, "ou", "ou=lost", "", missing)
		e.insertTree(t, tnode{id: lostOpen, parent: missing, anc: []int{missing}, kind: "ou", rdn: "ou=lost-open", nc: true, connection: e.adA})

		var badRows, deadParents []int
		orphans := []int{lost, lostOpen}
		scoped := []int{r, ctl, lost, lostOpen, noNC}
		for k, state := range bad {
			base := 100 + 10*k
			under, leaf, hollow := base, base+1, base+2
			dead, orphanOU, orphanUser := base+3, base+4, base+5
			add(under, r, "ou", fmt.Sprintf("ou=c-%s", state), state, r, p, head)
			add(leaf, r, "user", fmt.Sprintf("cn=l-%s", state), state, r, p, head)
			add(hollow, ok, "user", fmt.Sprintf("cn=h-%s", state), state, ok, r, p, head)
			add(dead, p, "ou", fmt.Sprintf("ou=d-%s", state), state, p, head)
			add(orphanOU, dead, "ou", fmt.Sprintf("ou=o-%s", state), "", dead, p, head)
			add(orphanUser, dead, "user", fmt.Sprintf("cn=o-%s", state), "", dead, p, head)
			badRows = append(badRows, under, leaf, hollow, dead)
			deadParents = append(deadParents, dead)
			orphans = append(orphans, orphanOU, orphanUser)
			scoped = append(scoped, dead)
		}
		// below is under an orphan and is not one itself; its path must not name the orphan above it.
		below := 200
		add(below, 100+4, "user", "cn=below", "", 100+4, 100+3, p, head)
		// An AD-connection row with no naming context, and an Entra row under its own connection.
		e.insertTree(t,
			tnode{id: noNC, parent: r, anc: []int{r, p, head}, kind: "ou", rdn: "ou=nonc", complete: true, connection: e.adA},
			tnode{id: cloud, kind: "ou", rdn: "ou=cloud", state: "active", complete: true, connection: e.enA})
		badRows = append(badRows, noNC, cloud)

		g := authz.ScopeGrant{}
		term := func(c inventory.ConnectionID, root int) {
			g.Include = append(g.Include, authz.ScopeTerm{Kind: authz.TermSubtree, Connection: rpID(string(c)), Root: rpID(tg(root))})
		}
		for _, n := range scoped {
			term(e.adA, n)
		}
		term(e.enA, cloud)
		x := exPort{env: e, r: exReader(t, e), scope: authztest.ReadScope(g)}
		list := func(t *testing.T, c inventory.ConnectionID, parent int, containers bool) []inventory.ExplorerEntry {
			t.Helper()
			es, _ := x.drain(t, inventory.ExplorerPageRequest{Connection: string(c), Object: tg(parent), ContainersOnly: containers, Limit: 3}, 40)
			return es
		}

		t.Run("roots", func(t *testing.T) {
			got := names(x.roots(t, "").Items)
			slices.Sort(got)
			if want := []string{"ctl", "r"}; !slices.Equal(got, want) {
				t.Fatalf("roots %v, want %v", got, want)
			}
			if l := x.roots(t, string(e.enA)); len(l.Items) != 0 {
				t.Fatalf("an Entra connection has roots: %+v", l.Items)
			}
		})
		t.Run("children", func(t *testing.T) {
			if got := names(list(t, e.adA, r, false)); !slices.Equal(got, []string{"ok", "u"}) {
				t.Fatalf("%v", got)
			}
			es := list(t, e.adA, r, true)
			if got := names(es); !slices.Equal(got, []string{"ok"}) || es[0].HasChildren {
				t.Fatalf("containers %v, or dead children counted: %+v", got, es)
			}
			for _, n := range deadParents {
				if es := list(t, e.adA, n, false); len(es) != 0 {
					t.Errorf("a parent that is not live (%d) lists %v", n, names(es))
				}
			}
			if es := list(t, e.enA, cloud, false); len(es) != 0 {
				t.Errorf("an Entra row lists %v", names(es))
			}
		})
		t.Run("node", func(t *testing.T) {
			if _, err := x.node(t, "", tg(u)); err != nil {
				t.Fatalf("the control is not found: %v", err)
			}
			for _, n := range badRows {
				for _, c := range []string{"", string(e.adA)} {
					if v, err := x.node(t, c, tg(n)); !errors.Is(err, inventory.ErrExplorerNotFound) {
						t.Errorf("row %d (connection %q) is returned: %+v %v", n, c, v.Node, err)
					}
				}
			}
			if v, err := x.node(t, string(e.enA), tg(cloud)); !errors.Is(err, inventory.ErrExplorerNotFound) {
				t.Errorf("the Entra row is returned: %+v %v", v.Node, err)
			}
		})
		// A tombstoned parent leaves its children complete until they are observed again (the writer repairs
		// only below a row that moved, arrived or changed completeness), so this state is reachable.
		t.Run("orphan_not_named_in_path", func(t *testing.T) {
			v, err := x.node(t, "", tg(below))
			if err != nil || len(v.Path) != 0 || v.Node.Parent != "" {
				t.Fatalf("path %+v, parent %q, %v: an orphan is named", v.Path, v.Node.Parent, err)
			}
		})
		t.Run("orphan_by_guid", func(t *testing.T) {
			for _, n := range orphans {
				if v, err := x.node(t, "", tg(n)); !errors.Is(err, inventory.ErrExplorerNotFound) {
					t.Errorf("orphan %d is returned: %q %v", n, v.Node.Name, err)
				}
				// The port refuses it as a parent too, whatever the caller asked first.
				if es := list(t, e.adA, n, false); len(es) != 0 {
					t.Errorf("orphan %d lists %v", n, names(es))
				}
			}
		})
	})
}
