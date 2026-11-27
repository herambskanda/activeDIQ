package uiprefs_test

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// T-2081: the uiprefs contract (spec home-report-widgets.md 2.2) as the bundled document states it.

type param struct {
	Ref  string `json:"$ref"`
	Name string `json:"name"`
	In   string `json:"in"`
}

type op struct {
	OperationID string              `json:"operationId"`
	Tags        []string            `json:"tags"`
	Permission  string              `json:"x-permission"`
	Parameters  []param             `json:"parameters"`
	Security    []map[string][]any  `json:"security"`
	Responses   map[string]struct{} `json:"responses"`
	RequestBody struct {
		Content map[string]struct {
			Schema struct {
				Ref string `json:"$ref"`
			} `json:"schema"`
		} `json:"content"`
	} `json:"requestBody"`
}

func load(t *testing.T) (map[string]map[string]op, map[string]json.RawMessage) {
	t.Helper()
	b, err := os.ReadFile("../../platform/apihost/spec/openapi.gen.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths      map[string]map[string]op `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	return doc.Paths, doc.Components.Schemas
}

func uiprefsOps(t *testing.T) map[string]op {
	paths, _ := load(t)
	out := map[string]op{}
	for p, item := range paths {
		for _, o := range item {
			if slices.Contains(o.Tags, "uiprefs") {
				if p != "/me/preferences/{key}" {
					t.Errorf("%s: unexpected uiprefs path %s", o.OperationID, p)
				}
				out[o.OperationID] = o
			}
		}
	}
	return out
}

// Acceptance 1: three operations, one permission, no tenant or account parameter, session principals only.
func TestUiPrefsOperationsHaveNoTenantOrAccountAndAreSessionOnly(t *testing.T) {
	ops := uiprefsOps(t)
	for _, id := range []string{"getUiPreference", "putUiPreference", "deleteUiPreference"} {
		o, ok := ops[id]
		if !ok {
			t.Fatalf("%s is missing from the contract", id)
		}
		if o.Permission != "uiprefs.self" {
			t.Errorf("%s binds %q, want uiprefs.self", id, o.Permission)
		}
		for _, p := range o.Parameters {
			if p.Ref != "" {
				if !strings.HasSuffix(p.Ref, "/parameters/Key") {
					t.Errorf("%s references parameter %s; only the path key is allowed", id, p.Ref)
				}
				continue
			}
			if p.Name != "key" || p.In != "path" {
				t.Errorf("%s declares parameter %s in %s; only the path key is allowed", id, p.Name, p.In)
			}
		}
		if len(o.Security) != 1 {
			t.Fatalf("%s security = %v, want exactly the session scheme", id, o.Security)
		}
		if _, bearer := o.Security[0]["bearer"]; bearer {
			t.Errorf("%s accepts a bearer token; preferences are session-only", id)
		}
		if _, ok := o.Security[0]["sessionCookie"]; !ok {
			t.Errorf("%s does not require the session cookie", id)
		}
	}
	if len(ops) != 3 {
		t.Errorf("%d uiprefs operations, want 3", len(ops))
	}
	_, schemas := load(t)
	for name, raw := range schemas {
		if !strings.Contains(name, "Preference") && !strings.Contains(name, "HomeWidget") {
			continue
		}
		s := strings.ToLower(string(raw))
		for _, bad := range []string{`"tenantid"`, `"accountid"`, `"userid"`, `"account"`} {
			if strings.Contains(s, bad) {
				t.Errorf("schema %s mentions %s; the principal is never a field", name, bad)
			}
		}
	}
}

// Acceptance 2: PUT carries ifRevision and answers 409 with the current value.
func TestPutCarriesIfRevisionAndConflictReturnsCurrent(t *testing.T) {
	ops := uiprefsOps(t)
	put := ops["putUiPreference"]
	if put.RequestBody.Content["application/json"].Schema.Ref == "" {
		t.Fatal("putUiPreference has no JSON request schema")
	}
	_, schemas := load(t)
	var body struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(schemas["UiPreferencePut"], &body); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(body.Required, "ifRevision") || body.Properties["ifRevision"] == nil {
		t.Errorf("UiPreferencePut must require ifRevision, has required=%v", body.Required)
	}
	if _, ok := put.Responses["409"]; !ok {
		t.Error("putUiPreference declares no 409")
	}
	var problem struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(schemas["Problem"], &problem); err != nil {
		t.Fatal(err)
	}
	if problem.Properties["current"] == nil {
		t.Error("the Problem schema carries no current, so a 409 cannot return the stored value")
	}
	if _, ok := ops["getUiPreference"].Responses["404"]; !ok {
		t.Error("getUiPreference declares no 404 for a preference never set")
	}
}
