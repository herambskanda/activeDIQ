package operation

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

func TestOutcomeCreatedRoundTrip(t *testing.T) {
	sub, err := step.SubjectOfObject("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
	if err != nil {
		t.Fatal(err)
	}
	in := Outcome{Created: []CreatedObject{{Subject: sub, Connection: "11111111-1111-4111-8111-111111111111", GUID: "33333333-3333-4333-8333-333333333333"}}}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out Outcome
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	if !reflect.DeepEqual(in, out) || out.Created[0].Subject != sub {
		t.Fatalf("round trip lost data: %s -> %+v", b, out)
	}
}

// The stored outcome carries exactly AlreadyApplied and the Action's Payload: a canary placed in every other
// field of Outcome (Tier0 findings, Created bindings) never reaches operation_steps.outcome.
func TestOutcomePayloadNoCanary(t *testing.T) {
	const canary = "CANARY-secret-9f3"
	sub, err := step.SubjectOfObject("11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222")
	if err != nil {
		t.Fatal(err)
	}
	b := encodeStoredOutcome(Outcome{
		AlreadyApplied: true,
		Payload:        []byte(`{"guid":"33333333-3333-4333-8333-333333333333"}`),
		Tier0:          []step.Tier0Finding{{Object: canary, Bases: []string{canary}}},
		Created:        []CreatedObject{{Subject: sub, Connection: canary, GUID: canary}},
	})
	if strings.Contains(string(b), canary) {
		t.Fatalf("a field outside the stored outcome reached it: %s", b)
	}
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(b, &keys); err != nil {
		t.Fatal(err)
	}
	for k := range keys {
		if k != "AlreadyApplied" && k != "Payload" {
			t.Errorf("stored outcome has an unexpected member %q: %s", k, b)
		}
	}
}
