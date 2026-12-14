package inventory_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// A change applied from the feed is history like one found by a full read: the patch writer records edited,
// moved, renamed and member changes, records nothing when nothing changed or before the baseline pass, and only
// for the tenant whose connection it is.
func TestApplyPatchesRecordsObjectHistory(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.dnTree(t)
		f := newForest()
		f.at(ouB, inventory.KindOU, nc1)
		const grp = "aaaaaaaa-0000-4000-8000-0000000000f7"
		g := f.at(grp, inventory.KindGroup, ouB)
		g.RDN, g.DN = "CN=Staff", "CN=Staff,OU=B,"+baseDN
		if _, err := e.populate(t, e.adA, t1, g); err != nil {
			t.Fatal(err)
		}
		r := e.historyReader(t)
		read := func(kind, guid string) []string {
			t.Helper()
			got, err := e.listChanges(t, r, e.a, e.scopeRoot(e.adA, nc1), chReq(kind, guid))
			if err != nil {
				t.Fatal(err)
			}
			out := []string{}
			for _, it := range got.Items {
				line := it.Kind
				for _, a := range it.Attributes {
					line += " " + a
				}
				if it.MembersAdded != 0 {
					line += " +member"
				}
				out = append(out, line)
			}
			return out
		}
		expect := func(step, kind, guid string, want ...string) {
			t.Helper()
			if got := read(kind, guid); !slices.Equal(got, want) {
				t.Errorf("%s: history %q, want %q (newest first)", step, got, want)
			}
		}
		user := func(p inventory.Patch) inventory.Patch { p.Object = inventory.GUID(uY); return p }
		uac := func(v int64) inventory.Patch {
			return user(inventory.Patch{UserAccountControl: inventory.Some(&v)})
		}
		department := func(v string) inventory.Patch {
			return user(inventory.Patch{Attributes: map[string]any{"department": v}})
		}
		at := func(h int) time.Time { return t2.Add(time.Duration(h) * time.Minute) }

		e.patch(t, at(0), department("Before the baseline"))
		if err := e.pass(t, e.adA, nc1, at(1)); err != nil {
			t.Fatal(err)
		}
		expect("before the first pass", "users", uY)

		e.patch(t, at(2), department("Finance"))
		expect("edit", "users", uY, "edited department")
		e.patch(t, at(3), uac(514))
		e.patch(t, at(4), uac(512))
		expect("disable and enable", "users", uY, "edited userAccountControl", "edited userAccountControl", "edited department")

		moved := "CN=Deep User,OU=B," + baseDN
		e.patch(t, at(5), user(inventory.Patch{Parent: inventory.Some(inventory.GUID(ouB)),
			RDN: inventory.Some("CN=Deep User"), DN: inventory.Some(moved)}))
		renamed := user(inventory.Patch{RDN: inventory.Some("CN=New Name"), DN: inventory.Some("CN=New Name,OU=B," + baseDN)})
		e.patch(t, at(6), renamed)
		want := []string{"renamed", "moved", "edited userAccountControl", "edited userAccountControl", "edited department"}
		expect("move and rename", "users", uY, want...)

		e.patch(t, at(7), renamed)
		e.patch(t, at(8), department("Finance"))
		e.patch(t, at(9), uac(512))
		expect("the same values again", "users", uY, want...)

		e.patch(t, at(10), inventory.Patch{Object: grp, Members: []inventory.GUID{inventory.GUID(uY)}})
		expect("member added", "groups", grp, "edited member +member")

		// Tenant B names tenant A's connection: nothing is applied and nothing is recorded or readable.
		err := e.tx(t, e.b, func(ctx context.Context, tx store.Tx) error {
			p := department("Other tenant")
			p.NC = nc1
			_, err := inventory.Ingester{Classifier: stubClassifier{at: at(11)}}.ApplyPatches(ctx, tx,
				inventory.PatchCycle{Connection: e.adA, Observed: at(11), Now: at(11), Patches: []inventory.Patch{p}})
			return err
		})
		if !errors.Is(err, inventory.ErrUnknownConnection) {
			t.Errorf("tenant B patching tenant A's connection: %v, want ErrUnknownConnection", err)
		}
		expect("after another tenant's patch", "users", uY, want...)
		if _, err := e.listChanges(t, r, e.b, e.scopeRoot(e.adA, nc1), chReq("users", uY)); !errors.Is(err, inventory.ErrObjectNotFound) {
			t.Errorf("tenant B reads tenant A's history: %v, want ErrObjectNotFound", err)
		}
	})
}
