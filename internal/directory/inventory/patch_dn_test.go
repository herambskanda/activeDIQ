package inventory_test

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const baseDN = "DC=corp,DC=example"

// dnTree stores head, OU A, OU B, and under A: OU X (comma and Unicode in its name) holding OU Y, which holds
// a user; and a user directly in X. Display dn and rdn are what a full read stores.
func (e *env) dnTree(t *testing.T) {
	t.Helper()
	f := newForest()
	named := func(o inventory.Observation, rdn, parentDN string) inventory.Observation {
		o.RDN, o.DN = rdn, rdn+","+parentDN
		return o
	}
	h := head()
	h.RDN, h.DN = "DC=corp", baseDN
	a := named(f.at(ouA, inventory.KindOU, nc1), "OU=A", baseDN)
	b := named(f.at(ouB, inventory.KindOU, nc1), "OU=B", baseDN)
	x := named(f.at(ouX, inventory.KindOU, ouA), `OU=Ops\, Ünï`, a.DN)
	y := named(f.at(ouY, inventory.KindOU, ouX), "OU=Y", x.DN)
	u := named(f.at(uY, inventory.KindUser, ouY), "CN=Deep User", y.DN)
	ux := named(f.at(uX, inventory.KindUser, ouX), "CN=Shallow User", x.DN)
	if _, err := e.populate(t, e.adA, t1, h, a, b, x, y, u, ux); err != nil {
		t.Fatal(err)
	}
}

func (e *env) dnOnly(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		rs, err := tx.Query(ctx, `SELECT object_guid::text, dn FROM public.directory_objects WHERE connection_id = $1::uuid`, string(e.adA))
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var g, dn string
			if err := rs.Scan(&g, &dn); err != nil {
				return err
			}
			out[g] = dn
		}
		return rs.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (e *env) patch(t *testing.T, at time.Time, ps ...inventory.Patch) {
	t.Helper()
	ing := inventory.Ingester{Classifier: stubClassifier{at: at}}
	for i := range ps {
		ps[i].NC = nc1
	}
	err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		_, err := ing.ApplyPatches(ctx, tx, inventory.PatchCycle{Connection: e.adA, Observed: at, Now: at, Patches: ps})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// moveX is the change DirSync reports for OU X when it is moved under B and renamed.
func moveX(newRDN string) inventory.Patch {
	return inventory.Patch{Object: ouX, Parent: inventory.Some(inventory.GUID(ouB)),
		RDN: inventory.Some(newRDN), DN: inventory.Some(newRDN + ",OU=B," + baseDN)}
}

func TestPatchRederivesDescendantDN(t *testing.T) {
	const x2 = `OU=Moved\, Ünï`
	want := map[string]string{
		ouX: x2 + ",OU=B," + baseDN,
		ouY: "OU=Y," + x2 + ",OU=B," + baseDN,
		uY:  "CN=Deep User,OU=Y," + x2 + ",OU=B," + baseDN,
		uX:  "CN=Shallow User," + x2 + ",OU=B," + baseDN,
	}
	// A stale own dn for the descendants, as a report of the child made before the move would carry.
	stale := func(g, rdn, dn string) inventory.Patch {
		return inventory.Patch{Object: inventory.GUID(g), RDN: inventory.Some(rdn), DN: inventory.Some(dn),
			DisplayName: inventory.Some("touched")}
	}
	staleUY := stale(uY, "CN=Deep User", `CN=Deep User,OU=Y,OU=Ops\, Ünï,OU=A,`+baseDN)
	staleY := stale(ouY, "OU=Y", `OU=Y,OU=Ops\, Ünï,OU=A,`+baseDN)

	orders := map[string]func(e *env){
		"parent only": func(e *env) { e.patch(t, t2, moveX(x2)) },
		"children before parent, separate batches": func(e *env) {
			e.patch(t, t2, staleUY, staleY)
			e.patch(t, t2.Add(time.Minute), moveX(x2))
		},
		"children after parent, separate batches": func(e *env) {
			e.patch(t, t2, moveX(x2))
			e.patch(t, t2.Add(time.Minute), staleUY, staleY)
		},
		"one batch": func(e *env) { e.patch(t, t2, staleUY, moveX(x2), staleY) },
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		for name, run := range orders {
			t.Run(name, func(t *testing.T) {
				e := setup(t, s)
				e.dnTree(t)
				before := e.rows(t, e.a, e.adA)
				run(e)
				got := e.dnOnly(t)
				for g, w := range want {
					if got[g] != w {
						t.Errorf("dn of %s = %q, want %q", g, got[g], w)
					}
				}
				if got[ouA] != "OU=A,"+baseDN || got[ouB] != "OU=B,"+baseDN {
					t.Errorf("untouched OUs changed: %q %q", got[ouA], got[ouB])
				}
				after := e.rows(t, e.a, e.adA)
				if g := after[ouX].Ancestry; len(g) != 2 || g[0] != ouB || g[1] != nc1 {
					t.Errorf("ouX ancestry = %v, want [B nc1]", g)
				}
				if d := after[uY].Ancestry; len(d) != 4 || d[0] != ouY || d[1] != ouX || d[2] != ouB || d[3] != nc1 || !after[uY].Complete {
					t.Errorf("uY ancestry = %v complete=%v, want [Y X B nc1]", d, after[uY].Complete)
				}
				if len(before[uY].Ancestry) != 4 {
					t.Errorf("fixture: uY ancestry before = %v", before[uY].Ancestry)
				}
			})
		}
	})
}

// A parent without a dn (a stub) must not blank or garble its children's dn.
func TestPatchKeepsDNWhenParentHasNone(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.dnTree(t)
		e.patch(t, t2, inventory.Patch{Object: ouX, DN: inventory.Some(""), RDN: inventory.Some("")})
		got := e.dnOnly(t)
		if want := "OU=Y,OU=Ops\\, Ünï,OU=A," + baseDN; got[ouY] != want {
			t.Errorf("dn of Y = %q, want %q", got[ouY], want)
		}
	})
}
