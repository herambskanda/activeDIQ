package operation

import (
	"encoding/json"
	"reflect"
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
