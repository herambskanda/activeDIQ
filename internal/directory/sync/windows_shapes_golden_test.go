package sync_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/store"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// T-1320: the ObjectChange shapes in testdata/windows are what the connector's ChangeFeed streamed from the
// Windows lab DC (dc1, Server 2025, Recycle Bin on), captured by internal/connector/read TestWinLabFeed*
// (tags lab windowslab, WIN_CAPTURE_DIR). Samba cannot produce a tombstone, a recycled object or a ranged member
// list, so these pin the contract §6.4 claims that were [UNVERIFIED Windows]. Expectations come from the spec
// (DM-18.I2: a change names only what it carries; a tombstone keeps the object's identity and parent) and from the
// capture's own GUIDs, never from what the mapper happens to return. Recapture with:
//
//	lab/windows/bin/with-dc1-lock -- env WIN_CAPTURE_DIR=$PWD/internal/directory/sync/testdata/windows WIN_LAB_DC_ADDR=<dc1> \
//	  go test -tags 'lab windowslab' ./internal/connector/read -run TestWinLabFeed
//
// What the capture established (also in knowledge/development/architecture/connector-contract.md §6.4):
//   - a DELETED change has the tombstone DN ("CN=x\0ADEL:<guid>,CN=Deleted Objects,…"), parent_guid = the Deleted Objects
//     container (not the old parent), and only name + lastKnownParent; objectClass is NOT returned;
//   - an object created and deleted between two polls arrives once, DELETED, with the full attribute set;
//   - a RECYCLED change keeps the tombstone DN and carries only the few attributes recycling leaves (no objectClass,
//     no SID, no sAMAccountName);
//   - member deltas name members by DN only (no GUID), in one VALUES_ADDED/REMOVED attribute, however many (1600
//     values arrive in one attribute: no range suffix reaches the consumer).

func loadWinChange(t *testing.T, name string) *connectorv1.ObjectChange {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "windows", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	c := &connectorv1.ObjectChange{}
	if err := protojson.Unmarshal(b, c); err != nil {
		t.Fatal(err)
	}
	return c
}

func winPlan(t *testing.T, name string) (*connectorv1.ObjectChange, dsync.Planned) {
	t.Helper()
	ch := loadWinChange(t, name)
	p, err := changeMapper(t).Plan(ch)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return ch, p
}

func guidText(g *connectorv1.Guid) string {
	b := g.GetValue()
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func textOf(ch *connectorv1.ObjectChange, attr string) string {
	for _, a := range ch.GetAttributes() {
		if strings.EqualFold(a.GetName(), attr) && len(a.GetValues()) == 1 {
			return a.GetValues()[0].GetText()
		}
	}
	return ""
}

func attrOf(ch *connectorv1.ObjectChange, attr string) *connectorv1.AttributeChange {
	for _, a := range ch.GetAttributes() {
		if strings.EqualFold(a.GetName(), attr) {
			return a
		}
	}
	return nil
}

// ---- Plan: no database -----------------------------------------------------------------------------------------

func Test_windows_a_creation_carries_everything_a_row_needs(t *testing.T) {
	for _, n := range []string{"created-user", "created-group", "created-user-to-delete"} {
		ch, p := winPlan(t, n)
		pt := p.Patch
		if pt.Create == nil {
			t.Errorf("%s: a creation on Windows must build a row (it carries class, whenCreated, SID, account name)", n)
			continue
		}
		if pt.Object != inventory.GUID(guidText(ch.GetObjectGuid())) || pt.Parent.Value != inventory.GUID(guidText(ch.GetParentGuid())) {
			t.Errorf("%s: object/parent %s/%s", n, pt.Object, pt.Parent.Value)
		}
		if pt.State.Value != inventory.ObjLive || pt.Reread || p.MembersUnresolved != 0 {
			t.Errorf("%s: state %v reread %v unresolved %d", n, pt.State.Value, pt.Reread, p.MembersUnresolved)
		}
		if pt.SAMAccountName.Value != textOf(ch, "sAMAccountName") || pt.DN.Value != ch.GetDn().GetDisplayDn() {
			t.Errorf("%s: sam %q dn %q", n, pt.SAMAccountName.Value, pt.DN.Value)
		}
	}
}

func Test_windows_a_modification_names_only_the_changed_attribute(t *testing.T) {
	ch, p := winPlan(t, "modified-user")
	if len(ch.GetAttributes()) != 1 || attrOf(ch, "description") == nil {
		t.Fatalf("capture changed: %v", ch.GetAttributes())
	}
	pt := p.Patch
	if pt.Create != nil || pt.Parent.Set || pt.SAMAccountName.Set || pt.SID.Set || pt.UserAccountControl.Set || pt.PwdLastSet.Set || pt.GroupType.Set || pt.WhenCreated.Set {
		t.Errorf("a field the change did not carry is set: %+v", pt)
	}
	if pt.Attributes["description"] != "t1320 changed" || len(pt.Attributes) != 1 {
		t.Errorf("attributes: %v", pt.Attributes)
	}
}

// A Windows DirSync member value is a DN with no GUID (the capture): an add cannot be named, so no edge is written
// and the group is read (its existing edges stay); a removal cannot be named either, so the group's edges are
// ended and it is read (DM-19.I5: never leave a removed edge active). T-2038: the engine reads exactly the groups
// with member deltas.
func Test_windows_member_deltas_name_members_by_dn_only(t *testing.T) {
	ch, p := winPlan(t, "member-added")
	a := attrOf(ch, "member")
	if a.GetOp() != connectorv1.ChangeOp_CHANGE_OP_VALUES_ADDED || len(a.GetValues()) != 2 || a.GetValues()[0].GetDn().GetGuid() != nil {
		t.Fatalf("capture is not a DN-only VALUES_ADDED of 2: %v", a)
	}
	if len(p.Patch.Members) != 0 || p.MembersUnresolved != 2 || p.Patch.Reread || !p.Patch.NeedsRead || p.Patch.MembersComplete {
		t.Errorf("add: members %v unresolved %d reread %v complete %v", p.Patch.Members, p.MembersUnresolved, p.Patch.Reread, p.Patch.MembersComplete)
	}
	ch, p = winPlan(t, "member-removed")
	if a := attrOf(ch, "member"); a.GetOp() != connectorv1.ChangeOp_CHANGE_OP_VALUES_REMOVED || len(a.GetValues()) != 1 {
		t.Fatalf("capture is not a VALUES_REMOVED of 1: %v", a)
	}
	if !p.Patch.Reread || p.MembersUnresolved != 1 || len(p.Patch.RemovedMembers) != 0 {
		t.Errorf("remove: reread %v unresolved %d removed %v", p.Patch.Reread, p.MembersUnresolved, p.Patch.RemovedMembers)
	}
}

// 1600 members (above MaxValRange 1500) arrive as one attribute, not as member;range=… pieces: every value is
// accounted for, none is dropped for being unnamed.
func Test_windows_ranged_member_delta_is_one_complete_attribute(t *testing.T) {
	ch, p := winPlan(t, "member-added-ranged")
	var members int
	for _, a := range ch.GetAttributes() {
		if strings.Contains(a.GetName(), ";") {
			t.Errorf("a range suffix reached the consumer: %q", a.GetName())
		}
		if strings.EqualFold(a.GetName(), "member") {
			members += len(a.GetValues())
		}
	}
	if members != 1600 || p.MembersUnresolved != 1600 {
		t.Errorf("member values %d, unresolved %d, want 1600/1600", members, p.MembersUnresolved)
	}
}

func Test_windows_a_tombstone_keeps_identity_and_is_not_a_move(t *testing.T) {
	for _, n := range []string{"deleted-user", "created-and-deleted-user"} {
		ch, p := winPlan(t, n)
		pt := p.Patch
		if ch.GetState() != connectorv1.ObjectState_OBJECT_STATE_DELETED || pt.State.Value != inventory.ObjDeleted {
			t.Fatalf("%s: state %v/%v", n, ch.GetState(), pt.State.Value)
		}
		if !strings.Contains(ch.GetDn().GetDisplayDn(), ",CN=Deleted Objects,") || !strings.Contains(ch.GetDn().GetDisplayDn(), "\\0ADEL:"+guidText(ch.GetObjectGuid())) {
			t.Errorf("%s: tombstone dn %q does not embed the object's GUID", n, ch.GetDn().GetDisplayDn())
		}
		// parent_guid on the wire is the Deleted Objects container; the object's own parent must not move there.
		if pt.Parent.Set {
			t.Errorf("%s: a tombstone moved the object under %s", n, pt.Parent.Value)
		}
		if got := pt.Attributes["lastKnownParent"]; got == nil || got == "" {
			t.Errorf("%s: lastKnownParent not kept (%v)", n, pt.Attributes)
		}
	}
	// objectClass is not returned for a plain tombstone; it is when the object was created in the same cycle.
	if attrOf(loadWinChange(t, "deleted-user"), "objectClass") != nil {
		t.Error("capture changed: a tombstone now carries objectClass")
	}
	if attrOf(loadWinChange(t, "created-and-deleted-user"), "objectClass") == nil {
		t.Error("capture changed: create+delete in one cycle lost its attributes")
	}
}

func Test_windows_a_recycled_object_is_state_recycled_with_almost_nothing_else(t *testing.T) {
	ch, p := winPlan(t, "recycled-object")
	if p.Patch.State.Value != inventory.ObjRecycled || ch.GetState() != connectorv1.ObjectState_OBJECT_STATE_RECYCLED {
		t.Fatalf("state %v/%v", ch.GetState(), p.Patch.State.Value)
	}
	for _, a := range []string{"objectClass", "objectSid", "sAMAccountName", "lastKnownParent"} {
		if attrOf(ch, a) != nil {
			t.Errorf("capture changed: recycled object carries %s", a)
		}
	}
	if p.Patch.Parent.Set || p.Patch.SID.Set || p.Patch.SAMAccountName.Set {
		t.Errorf("recycling must not clear identity columns: %+v", p.Patch)
	}
}

// ---- Applier: the inventory a captured sequence gives ------------------------------------------------------------

func winRow(t *testing.T, e *env, guid string) map[string]any {
	t.Helper()
	var js map[string]any
	err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT to_jsonb(d)::text FROM public.directory_objects d WHERE connection_id = $1::uuid AND object_guid = $2::uuid`, string(e.conn), guid)
		if err != nil {
			return err
		}
		defer rows.Close()
		if rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			js = map[string]any{}
			return json.Unmarshal([]byte(s), &js)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return js
}

func winMembers(t *testing.T, e *env, group string) []string {
	t.Helper()
	var out []string
	err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT target_guid::text FROM public.links WHERE connection_id = $1::uuid AND source_guid = $2::uuid AND link_attr = 'member' AND state = 'active' ORDER BY 1`, string(e.conn), group)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// winSeed stores the head and the OU the captured objects sit in (their GUID is the captures' parent_guid).
func winSeed(t *testing.T, e *env, ap *dsync.Applier) string {
	t.Helper()
	created := loadWinChange(t, "created-user")
	ouGUID := created.GetParentGuid()
	// The OU's dn is the captured user's own dn minus its rdn: a parent whose stored dn disagrees with its
	// children's would (rightly) rebase them.
	userDN := created.GetDn().GetDisplayDn()
	i := strings.Index(userDN, ",")
	if i < 0 {
		t.Fatalf("capture dn %q has no parent", userDN)
	}
	ou := live(staff, userDN[i+1:], hGUID, classes("top", "organizationalUnit"), cset("whenCreated", gen(t0)))
	ou.ObjectGuid = ouGUID
	if rep := e.apply(t, ap, t0, newHead(), ou); rep.Created != 2 || rep.Refused != 0 {
		t.Fatalf("seed: %+v", rep)
	}
	return guidText(ouGUID)
}

func Test_windows_captured_cycle_gives_the_expected_inventory(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		ap := applier(t)
		ou := winSeed(t, e, ap)
		user, grp, victim := loadWinChange(t, "created-user"), loadWinChange(t, "created-group"), loadWinChange(t, "created-user-to-delete")
		uG, gG, vG := guidText(user.GetObjectGuid()), guidText(grp.GetObjectGuid()), guidText(victim.GetObjectGuid())

		// Poll 1: three creations.
		rep := e.apply(t, ap, t1, user, grp, victim)
		if rep.Created != 3 || rep.Refused != 0 || len(rep.NeedsRead) != 0 {
			t.Fatalf("creations: %+v", rep)
		}
		r := winRow(t, e, uG)
		if r["state"] != "live" || r["parent_guid"] != ou || r["dn"] != user.GetDn().GetDisplayDn() || r["sam_account_name"] != textOf(user, "sAMAccountName") {
			t.Fatalf("created user row: %v", r)
		}
		if r := winRow(t, e, gG); r["state"] != "live" || r["parent_guid"] != ou {
			t.Fatalf("created group row: %v", r)
		}

		// Poll 2: a modification changes the description and nothing else.
		before := winRow(t, e, uG)
		e.apply(t, ap, t2, loadWinChange(t, "modified-user"))
		after := winRow(t, e, uG)
		for k, v := range before {
			if k == "observed_at" || k == "updated_at" || k == "attributes" {
				continue
			}
			if fmt.Sprint(after[k]) != fmt.Sprint(v) {
				t.Errorf("modification changed %s: %v -> %v", k, v, after[k])
			}
		}
		if !strings.Contains(fmt.Sprint(after["attributes"]), "t1320 changed") {
			t.Errorf("description not stored: %v", after["attributes"])
		}

		// Poll 3: DN-only member deltas. The add writes no edge and names the group for a read; the removal leaves no active edge and names the group for a read.
		rep = e.apply(t, ap, t2, loadWinChange(t, "member-added"))
		if rep.Refused != 0 || !slices.Equal(rep.NeedsRead, []inventory.GUID{inventory.GUID(gG)}) || len(winMembers(t, e, gG)) != 0 {
			t.Errorf("member add: %+v edges %v", rep, winMembers(t, e, gG))
		}
		rep = e.apply(t, ap, t2, loadWinChange(t, "member-removed"))
		if !slices.Equal(rep.NeedsRead, []inventory.GUID{inventory.GUID(gG)}) || len(winMembers(t, e, gG)) != 0 {
			t.Errorf("member removal: needs-read %v edges %v", rep.NeedsRead, winMembers(t, e, gG))
		}

		// Poll 4: the delete keeps identity and parent, and is not a move into Deleted Objects.
		vBefore := winRow(t, e, vG)
		del := loadWinChange(t, "deleted-user")
		if guidText(del.GetObjectGuid()) != vG {
			t.Fatal("capture mismatch: deleted-user is not created-user-to-delete's tombstone")
		}
		e.apply(t, ap, t2.Add(time.Hour), del)
		r = winRow(t, e, vG)
		if r["state"] != "deleted" || r["parent_guid"] != vBefore["parent_guid"] || r["sam_account_name"] != vBefore["sam_account_name"] || r["sid"] != vBefore["sid"] {
			t.Errorf("deleted row lost identity: %v", r)
		}
		if !strings.Contains(fmt.Sprint(r["dn"]), "CN=Deleted Objects") {
			t.Errorf("dn %v", r["dn"])
		}

		// Recycling (shape captured from another object, re-addressed to this one: a derived fixture) ends in recycled
		// and a replay of the DELETED does not bring it back.
		rec := loadWinChange(t, "recycled-object")
		rec.ObjectGuid = del.GetObjectGuid()
		e.apply(t, ap, t2.Add(2*time.Hour), rec)
		r = winRow(t, e, vG)
		if r["state"] != "recycled" || r["sam_account_name"] != vBefore["sam_account_name"] || r["parent_guid"] != vBefore["parent_guid"] {
			t.Errorf("recycled row: %v", r)
		}
		e.apply(t, ap, t2.Add(3*time.Hour), del)
		if winRow(t, e, vG)["state"] != "recycled" {
			t.Errorf("a replayed DELETED regressed a recycled object")
		}
	})
}

// Created and deleted between two polls: the first the inventory hears of the object is its tombstone.
func Test_windows_object_created_and_deleted_between_polls_is_stored_deleted(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		ap := applier(t)
		winSeed(t, e, ap)
		ch := loadWinChange(t, "created-and-deleted-user")
		rep := e.apply(t, ap, t1, ch)
		if rep.Refused != 0 || rep.Created != 1 {
			t.Fatalf("report %+v", rep)
		}
		r := winRow(t, e, guidText(ch.GetObjectGuid()))
		if r["state"] != "deleted" || r["sam_account_name"] != textOf(ch, "sAMAccountName") {
			t.Errorf("row: %v", r)
		}
	})
}

// A recycled or deleted change for an object the inventory never saw carries no class or name: it must not be
// refused, and it must not invent identity.
func Test_windows_a_tombstone_for_an_unseen_object_stores_no_invented_identity(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		ap := applier(t)
		winSeed(t, e, ap)
		for _, n := range []string{"deleted-user", "recycled-object"} {
			ch := loadWinChange(t, n)
			rep := e.apply(t, ap, t1, ch)
			if rep.Refused != 0 {
				t.Errorf("%s refused: %+v", n, rep)
			}
			r := winRow(t, e, guidText(ch.GetObjectGuid()))
			if r == nil {
				t.Fatalf("%s: a tombstone for an unseen object left no row, so a later live replay could not be told from a new object", n)
			}
			if r["sam_account_name"] != "" && r["sam_account_name"] != nil || r["sid"] != nil {
				t.Errorf("%s: invented identity: sam=%v sid=%v", n, r["sam_account_name"], r["sid"])
			}
			want := map[string]string{"deleted-user": "deleted", "recycled-object": "recycled"}[n]
			if r["state"] != want {
				t.Errorf("%s: state %v, want %s", n, r["state"], want)
			}
		}
	})
}
