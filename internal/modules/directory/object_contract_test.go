package directory_test

import (
	"context"
	"errors"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/directory"
	"github.com/skenzeriq/activediq/internal/modules/directory/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
)

// Contract tests of the object page reads (M2a-F4 S1, spec directory-object-page.md): getDirectoryObject,
// listDirectoryObjectHistory, listDirectoryGroupMembers. They read the bundled contract the server serves.

var objectOps = []struct{ id, path string }{
	{"getDirectoryObject", "/directory/objects/{kind}/{objectGuid}"},
	{"listDirectoryObjectHistory", "/directory/objects/{kind}/{objectGuid}/history"},
	{"listDirectoryGroupMembers", "/directory/objects/groups/{objectGuid}/members"},
}

// The three operations exist as permissioned reads under directory.read, in preview.
func TestObjectOperationsExist(t *testing.T) {
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]apihost.Operation{}
	for _, op := range doc.Operations() {
		got[op.ID] = op
	}
	for _, want := range objectOps {
		op, ok := got[want.id]
		if !ok {
			t.Errorf("operation %s is missing", want.id)
			continue
		}
		if op.Method != "GET" || op.Path != want.path || op.Permission != "directory.read" || op.Class != "read" || op.Tag != "directory" {
			t.Errorf("%s = %+v", want.id, op)
		}
	}
}

// Parameters are typed only: the GUID and connection are uuids, the cursor is opaque and bounded, the kind
// is a closed enum, no DN or free-form key is accepted, and a GET takes no body.
func TestObjectParametersAreTypedOnly(t *testing.T) {
	d := loadBundle(t)
	allowed := map[string]bool{"kind": true, "objectGuid": true, "connection": true, "cursor": true, "limit": true, "changeKind": true, "q": true, "view": true}
	for _, op := range objectOps {
		get := sub(t, d, "paths", op.path, "get")
		params, _ := get["parameters"].([]any)
		for _, p := range params {
			pm := resolveParam(t, d, p.(map[string]any))
			name, _ := pm["name"].(string)
			if !allowed[name] {
				t.Errorf("%s: unexpected parameter %q", op.id, name)
			}
			sch, _ := pm["schema"].(map[string]any)
			switch name {
			case "objectGuid", "connection":
				if sch["type"] != "string" || sch["format"] != "uuid" {
					t.Errorf("%s: %s must be a uuid, got %v", op.id, name, sch)
				}
			case "cursor":
				if sch["type"] != "string" || sch["maxLength"] != float64(512) {
					t.Errorf("%s: cursor must be an opaque string of at most 512, got %v", op.id, sch)
				}
			case "q":
				if sch["type"] != "string" || sch["maxLength"] == nil {
					t.Errorf("%s: q must be a bounded string, got %v", op.id, sch)
				}
			}
			if name == "objectGuid" && pm["in"] != "path" {
				t.Errorf("%s: objectGuid must be a path parameter", op.id)
			}
		}
		if _, has := get["requestBody"]; has {
			t.Errorf("%s: a GET read takes no body", op.id)
		}
		for _, code := range []string{"200", "400", "401", "403", "404", "429", "503"} {
			if _, ok := get["responses"].(map[string]any)[code]; !ok {
				t.Errorf("%s: no %s response", op.id, code)
			}
		}
	}
}

// The URL kind is the closed set of the four object kinds the page serves.
func TestObjectKindParameterIsClosed(t *testing.T) {
	d := loadBundle(t)
	for _, id := range []string{"getDirectoryObject", "listDirectoryObjectHistory"} {
		path := objectOps[0].path
		if id == "listDirectoryObjectHistory" {
			path = objectOps[1].path
		}
		var found bool
		for _, p := range sub(t, d, "paths", path, "get")["parameters"].([]any) {
			pm := resolveParam(t, d, p.(map[string]any))
			if pm["name"] != "kind" {
				continue
			}
			found = true
			sch := pm["schema"].(map[string]any)
			if ref, ok := sch["$ref"].(string); ok {
				sch = schema(t, d, ref[strings.LastIndex(ref, "/")+1:])
			}
			if got := strs(sch["enum"]); !slices.Equal(got, []string{"users", "groups", "computers", "contacts"}) {
				t.Errorf("%s: kind enum = %v", id, got)
			}
			if pm["in"] != "path" {
				t.Errorf("%s: kind must be a path parameter", id)
			}
		}
		if !found {
			t.Errorf("%s has no kind parameter", id)
		}
	}
}

// Decision 4, 5 and 10 of the spec: the history never carries an old DN, a value, or a blank actor; the
// actor is a closed union; the member counts and the out-of-scope counts are all present.
func TestObjectChangeShape(t *testing.T) {
	d := loadBundle(t)
	c := schema(t, d, "ObjectChange")
	props := c["properties"].(map[string]any)
	for _, f := range []string{"changeId", "source", "changeKind", "attributesChanged", "observedAt", "actor", "dn", "membersAdded", "membersRemoved", "membersAddedOutOfScope", "membersRemovedOutOfScope"} {
		if _, ok := props[f]; !ok {
			t.Errorf("ObjectChange lacks %s", f)
		}
	}
	for _, banned := range []string{"oldDn", "previousDn", "fromDn", "oldValue", "newValue", "value", "values"} {
		if _, ok := props[banned]; ok {
			t.Errorf("ObjectChange has %q: no old DN and no attribute value is ever returned (decisions 5, 10)", banned)
		}
	}
	src := schema(t, d, "ObjectChangeSource")
	if got := strs(src["enum"]); !slices.Contains(got, "change") || !slices.Contains(got, "audit") {
		t.Errorf("ObjectChangeSource = %v, want change and audit (audit reserved)", got)
	}
	actor := schema(t, d, "ObjectChangeActor")
	if ref := refName(actor["properties"].(map[string]any)["kind"]); ref != "ObjectChangeActorKind" {
		t.Fatalf("actor.kind = %q", ref)
	}
	if got := strs(schema(t, d, "ObjectChangeActorKind")["enum"]); !slices.Equal(got, []string{"notRecorded", "activediq"}) {
		t.Errorf("actor kind = %v", got)
	}
	if !slices.Contains(strs(actor["required"]), "kind") {
		t.Error("actor.kind must be required: the field is never blank")
	}
}

// Both reads and the member list say when the GUID was ambiguous; the object read carries freshness.
func TestObjectResponsesCarryAmbiguityAndFreshness(t *testing.T) {
	d := loadBundle(t)
	for _, name := range []string{"DirectoryObject", "ObjectHistory", "GroupMembers"} {
		props := schema(t, d, name)["properties"].(map[string]any)
		if _, ok := props["ambiguous"]; !ok {
			t.Errorf("%s lacks ambiguous", name)
		}
	}
	props := schema(t, d, "DirectoryObject")["properties"].(map[string]any)
	for _, f := range []string{"asOf", "stale", "kind", "objectGuid", "connection", "state", "dn", "displayName"} {
		if _, ok := props[f]; !ok {
			t.Errorf("DirectoryObject lacks %s", f)
		}
	}
	if _, ok := schema(t, d, "ObjectHistory")["properties"].(map[string]any)["retention"]; !ok {
		t.Error("ObjectHistory lacks retention")
	}
	if _, has := schema(t, d, "GroupMembers")["properties"].(map[string]any)["total"]; has {
		t.Error("GroupMembers carries scoped counts, never a total over the unscoped group (LF-39)")
	}
}

// Until S2 and S3 land the read models, the operations answer 501 and never a made-up object.
func TestObjectReadsAnswerNotImplementedUntilTheirSlicesLand(t *testing.T) {
	h := directory.Handlers{}
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"object": func() error { _, err := h.GetDirectoryObject(ctx, api.GetDirectoryObjectInput{}); return err },
		"history": func() error {
			_, err := h.ListDirectoryObjectHistory(ctx, api.ListDirectoryObjectHistoryInput{})
			return err
		},
		"members": func() error {
			_, err := h.ListDirectoryGroupMembers(ctx, api.ListDirectoryGroupMembersInput{})
			return err
		},
	} {
		var p *apitypes.Problem
		if err := call(); !errors.As(err, &p) || p.Status != 501 {
			t.Errorf("%s: want a 501 problem, got %v", name, err)
		}
	}
}

// AC26 to AC28 (plan M2a-F4 section 10): the spec defines each operation by objectGuid with its route, the
// not-found rule, the History rows each caller sees, and the slices that build it. The spec and the contract
// must not drift apart: every operation and route the contract serves is named in the spec.
func TestGetDirectoryObject_ContractMatchesSpec(t *testing.T) {
	raw, err := os.ReadFile("../../../knowledge/product/specs/directory-object-page.md")
	if err != nil {
		t.Fatal(err)
	}
	spec := string(raw)
	for _, op := range objectOps {
		if !strings.Contains(spec, "`"+op.id+"`") {
			t.Errorf("spec does not name %s", op.id)
		}
		if !strings.Contains(spec, op.path) {
			t.Errorf("spec does not give the route %s", op.path)
		}
	}
	for _, must := range []string{"ChangeRecord", "AuditEvent", "notRecorded", "Security review", "You do not have access to this object", "S2", "S7", "T-2467", "T-2468", "T-2469"} {
		if !strings.Contains(spec, must) {
			t.Errorf("spec lacks %q", must)
		}
	}
	for i := 1; i <= 10; i++ {
		if !strings.Contains(spec, "| D"+strconv.Itoa(i)+" |") {
			t.Errorf("spec lacks decision D%d", i)
		}
	}
}
