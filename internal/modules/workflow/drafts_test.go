package workflow

import (
	"errors"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

func Test_draft_actions_need_workflow_define(t *testing.T) {
	acts, err := draftActions()
	if err != nil || len(acts) != 3 {
		t.Fatalf("actions %d: %v", len(acts), err)
	}
	for _, a := range acts {
		d := a.Describe()
		if d.Permission != rbac.WorkflowDefine || !d.ControlPlane || d.AuditKind == "" || d.Target != operation.TargetStore {
			t.Errorf("descriptor %+v", d)
		}
	}
}

func Test_draft_body_and_if_match(t *testing.T) {
	body, err := draftBody(definitions.Definition{Name: "a"})
	if err != nil || !strings.Contains(body, `"stages":[]`) {
		t.Errorf("body %q: %v", body, err)
	}
	for _, d := range []definitions.Definition{{}, {Name: "a", Order: -1}, {Name: "a\x00"}} {
		if _, err := draftBody(d); !errors.Is(err, operation.ErrInvalid) {
			t.Errorf("%+v: %v", d, err)
		}
	}
	if n, err := ifMatchRevision(`"3"`); err != nil || n != 3 {
		t.Errorf("revision %d: %v", n, err)
	}
	for _, h := range []string{"", `"0"`, "x"} {
		if _, err := ifMatchRevision(h); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
}

func Test_new_definition_id_follows_the_key(t *testing.T) {
	tid, err := parseTenant("7b2f9c10-5d4e-4a8b-9c31-2e6f8a0b1d24")
	if err != nil {
		t.Fatal(err)
	}
	a := newDefinitionID(tid, "u", "key-one-1")
	if _, err := parseUUID(a); err != nil || a != newDefinitionID(tid, "u", "key-one-1") || a == newDefinitionID(tid, "u", "key-two-2") {
		t.Errorf("id %q: %v", a, err)
	}
}
