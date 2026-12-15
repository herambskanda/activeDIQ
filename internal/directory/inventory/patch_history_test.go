package inventory_test

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dirsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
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
		// Attribute edits are built as the feed builds them: from a DirSync change, through the ChangeMapper.
		feed := func(cs ...*connectorv1.AttributeChange) inventory.Patch { return feedPatch(t, uY, cs...) }
		department := func(v string) inventory.Patch { return feed(textChange("department", v)) }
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

		e.patch(t, at(11), feed(textChange("title", "Analyst"), textChange("department", "Sales")))
		want = append([]string{"edited department title"}, want...)
		expect("department and title changed", "users", uY, want...)
		e.patch(t, at(12), feed(&connectorv1.AttributeChange{Name: "title", Op: connectorv1.ChangeOp_CHANGE_OP_CLEARED}))
		want = append([]string{"edited title"}, want...)
		expect("title cleared", "users", uY, want...)

		e.patch(t, at(10), inventory.Patch{Object: grp, Members: []inventory.GUID{inventory.GUID(uY)}})
		expect("member added", "groups", grp, "edited member +member")

		// Tenant B names tenant A's connection: nothing is applied and nothing is recorded or readable.
		err := e.tx(t, e.b, func(ctx context.Context, tx store.Tx) error {
			p := department("Other tenant")
			p.NC = nc1
			_, err := inventory.Ingester{Classifier: stubClassifier{at: at(11)}}.ApplyPatches(ctx, tx,
				inventory.PatchCycle{Connection: e.adA, Observed: at(13), Now: at(13), Patches: []inventory.Patch{p}})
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

func textChange(name, v string) *connectorv1.AttributeChange {
	return &connectorv1.AttributeChange{Name: name, Op: connectorv1.ChangeOp_CHANGE_OP_SET, Values: []*connectorv1.AttributeValue{tv(v)}}
}

// feedPatch is the patch the ChangeMapper makes of a change to a live object of nc1.
func feedPatch(t *testing.T, object string, cs ...*connectorv1.AttributeChange) inventory.Patch {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(object, "-", ""))
	if err != nil {
		t.Fatal(err)
	}
	cm, err := dirsync.NewChangeMapper(dirsync.Config{NC: nc1})
	if err != nil {
		t.Fatal(err)
	}
	p, err := cm.Plan(&connectorv1.ObjectChange{ObjectGuid: &connectorv1.Guid{Value: b},
		State: connectorv1.ObjectState_OBJECT_STATE_LIVE, Attributes: cs})
	if err != nil {
		t.Fatal(err)
	}
	return p.Patch
}

// A patch does not rewrite the read marker, so the next full read finds it changed. That is not an edit.
func TestReadMarkerChangeIsNotHistory(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.dnTree(t)
		f := newForest()
		f.at(ouB, inventory.KindOU, nc1)
		const usr = "aaaaaaaa-0000-4000-8000-0000000000f8"
		u := f.at(usr, inventory.KindUser, ouB)
		u.RDN, u.DN = "CN=Marked", "CN=Marked,OU=B,"+baseDN
		u.Attributes = map[string]any{inventory.ReadMarkerKey: map[string]any{"mail": "not_observed"}}
		if _, err := e.populate(t, e.adA, t1, u); err != nil {
			t.Fatal(err)
		}
		if err := e.pass(t, e.adA, nc1, t2); err != nil {
			t.Fatal(err)
		}
		e.patch(t, t2.Add(time.Minute), feedPatch(t, usr, textChange("mail", "m@example.test")))
		u.Attributes = map[string]any{"mail": "m@example.test", inventory.ReadMarkerKey: map[string]any{"mail": "observed"}}
		if _, err := e.populate(t, e.adA, t2.Add(2*time.Minute), u); err != nil {
			t.Fatal(err)
		}
		got, err := e.listChanges(t, e.historyReader(t), e.a, e.scopeRoot(e.adA, nc1), chReq("users", usr))
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Items) != 1 || !slices.Equal(got.Items[0].Attributes, []string{"mail"}) {
			t.Errorf("history: %+v, want one edit of mail", got.Items)
		}
	})
}
