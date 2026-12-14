package ad_test

import (
	"context"
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/modules/ad"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

const (
	reportedGUID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	heldGUID     = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

// createCase plans one of the five create Actions and answers the planned RDN, class and naming attribute.
type createCase struct {
	id, class, naming string
	in                any
}

func createCases() []createCase {
	obj := func(name string) ad.ObjectCreateInput {
		return ad.ObjectCreateInput{ConnectionID: conn, NamingContext: nc, ParentGuid: ouA, Name: name}
	}
	group := obj("Sales Team")
	group.GroupScope = "global"
	return []createCase{
		{string(ad.CreateID), "user", "cn", createIn(map[string]string{"givenName": "A", "sn": "S"})},
		{"ad.group.create", "group", "cn", group},
		{"ad.computer.create", "computer", "cn", obj("PC01")},
		{"ad.contact.create", "contact", "cn", obj("Jo Contact")},
		{"ad.ou.create", "organizationalUnit", "ou", obj("Teams")},
	}
}

// Every create Action has a row above (O-F4K.create-verify): a new one without a row fails here.
func TestCreateCasesCoverEveryCreateAction(t *testing.T) {
	rows := map[operation.ActionID]bool{}
	for _, c := range createCases() {
		rows[operation.ActionID(c.id)] = true
	}
	creates := 0
	for id := range lifeActions(t, newDir(), defsFake{userTemplate()}) {
		if !strings.HasSuffix(string(id), ".create") {
			continue
		}
		creates++
		if !rows[id] {
			t.Errorf("%s has no row in createCases", id)
		}
	}
	if creates != 5 || len(rows) != 5 {
		t.Fatalf("%d create actions, %d rows, want five of each", creates, len(rows))
	}
}

// verifyCreate plans c, seeds the directory with held (GUID to planned RDN) under the planned parent and
// verifies an Apply that reported reportedGUID.
func verifyCreate(t *testing.T, c createCase, held ...string) (operation.Verdict, *dirFake) {
	t.Helper()
	d := newDir()
	act := lifeActions(t, d, defsFake{userTemplate()})[operation.ActionID(c.id)]
	if act == nil {
		t.Fatalf("no action %s", c.id)
	}
	sp := plan1(t, act, c.in)
	var pl struct {
		Parent string `json:"parent"`
		RDN    string `json:"rdn"`
	}
	if err := json.Unmarshal(sp.Payload, &pl); err != nil || pl.RDN == "" || pl.Parent != ouA {
		t.Fatalf("payload %s: %v", sp.Payload, err)
	}
	for _, g := range held {
		d.objs[g] = client.ObjectState{Exists: true, Class: c.class, Parent: pl.Parent, RDN: pl.RDN}
	}
	var unminted step.Step // the zero token: Verify reads no step here, and O1 forbids building one
	v, err := act.Verify(context.Background(), unminted, sp, operation.Outcome{Payload: []byte(`{"object":"` + reportedGUID + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.searched) != 1 || d.searched[0] != c.naming+"="+pl.RDN+" under "+ouA {
		t.Fatalf("searched %v", d.searched)
	}
	return v, d
}

func TestCreateVerifyLocatesIndependentlyOfApplyGuid(t *testing.T) {
	for _, c := range createCases() {
		t.Run(c.id, func(t *testing.T) {
			// Apply reports A; the directory holds the planned child under B, and also has an object A.
			v, _ := verifyCreate(t, c, heldGUID)
			if v.OK || v.Reason != "created_object_mismatch" || v.Object != "" {
				t.Fatalf("verdict %+v", v)
			}
			if v, _ := verifyCreate(t, c, reportedGUID); !v.OK || v.Object != reportedGUID {
				t.Fatalf("confirmed create: %+v", v)
			}
		})
	}
}

func TestCreateVerifyMissingAndAmbiguousChild(t *testing.T) {
	for _, c := range createCases() {
		t.Run(c.id, func(t *testing.T) {
			if v, _ := verifyCreate(t, c); v.OK || v.Reason != "created_object_not_found" {
				t.Fatalf("none: %+v", v)
			}
			if v, _ := verifyCreate(t, c, reportedGUID, heldGUID); v.OK || v.Reason != "created_object_ambiguous" {
				t.Fatalf("two: %+v", v)
			}
		})
	}
}

// The ref a verified create, move or restore leaves names the object, its container, class and kind.
func TestLifecycleRefs(t *testing.T) {
	d := newDir()
	acts := lifeActions(t, d, defsFake{userTemplate()})
	ref := func(id operation.ActionID, sp operation.StepPlan) (operation.DirectoryRef, bool) {
		return acts[id].(operation.RefRecorder).Ref(sp, heldGUID)
	}
	create := plan1(t, acts["ad.ou.create"], createCases()[4].in)
	got, ok := ref("ad.ou.create", create)
	if !ok || got != (operation.DirectoryRef{Object: heldGUID, Container: ouA, Class: "organizationalUnit", Kind: "create", Connection: conn, NC: authority.NamingContextID(nc)}) {
		t.Fatalf("create ref %+v %v", got, ok)
	}
	move := plan1(t, acts["ad.user.move"], ad.MoveInput{Target: target(), NewParentGuid: ouB})
	got, ok = ref("ad.user.move", move)
	if !ok || got.Kind != "move" || got.Container != ouB || got.Class != "user" || got.Object != heldGUID {
		t.Fatalf("move ref %+v %v", got, ok)
	}
	for id := range acts {
		if s := string(id); strings.HasSuffix(s, ".update") || strings.HasSuffix(s, ".delete") || strings.HasSuffix(s, ".rename") {
			if _, ok := acts[id].(operation.RefRecorder).Ref(move, heldGUID); ok {
				t.Errorf("%s records a ref", id)
			}
		}
	}
}
