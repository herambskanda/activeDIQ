package operation

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func TestSweepArgsRefuseAnyValue(t *testing.T) {
	for _, tc := range []struct {
		args string
		ok   bool
	}{
		{`{}`, true},
		{`{"tenant_id":"x"}`, true}, // recorded by Enqueue
		{`{"operation":"o"}`, false},
		{`[]`, false},
	} {
		if err := sweepArgs(jsontext.Value(tc.args)); (err == nil) != tc.ok {
			t.Errorf("sweepArgs(%s) = %v, want ok=%v", tc.args, err, tc.ok)
		}
	}
}

// The names-only registry the offline command builds registers the same kind the Runner does, with its
// validator, and no second registration of it is possible on the same registry.
func TestRegisterKindNamesSameKindAsRunner(t *testing.T) {
	reg := jobs.NewRegistry()
	if err := RegisterKindNames(reg); err != nil {
		t.Fatal(err)
	}
	if err := RegisterKindNames(reg); err == nil {
		t.Fatal("registering the names twice was accepted")
	}
	want := sweepKind(nil)
	if want.Name != JobSweep || want.ValidateArgs == nil || want.Mode != jobs.ModeManagedTx {
		t.Fatalf("sweep kind = %+v", want)
	}
}

var lowerUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// A schedule id is a lower-case UUID derived from the tenant: stable across seeds, different per tenant.
func TestSweepScheduleIDStablePerTenant(t *testing.T) {
	a, b := tenant.New(), tenant.New()
	if !lowerUUID.MatchString(sweepScheduleID(a)) {
		t.Fatalf("id %q is not a lower-case UUID", sweepScheduleID(a))
	}
	if sweepScheduleID(a) != sweepScheduleID(a) || sweepScheduleID(a) == sweepScheduleID(b) {
		t.Fatal("schedule id is not a stable per-tenant value")
	}
}

// The stored outcome of an applied step is exactly {AlreadyApplied, Payload}: Tier0 findings and the
// M2c-F0 Created bindings never reach operation_steps.outcome, so a decoded value cannot feed a deferred
// Verify. The payload round-trips byte for byte (the undo of a create reads the created GUID from it).
func TestStoredOutcomeCarriesOnlyAlreadyAppliedAndPayload(t *testing.T) {
	out := Outcome{AlreadyApplied: true, Payload: []byte(`{"Object":"g"}`),
		Created: []CreatedObject{{}}}
	b := encodeStoredOutcome(out)
	var m map[string]jsontext.Value
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if len(m) != 2 || m["AlreadyApplied"] == nil || m["Payload"] == nil {
		t.Fatalf("stored outcome keys = %s, want exactly AlreadyApplied and Payload", b)
	}
	var back storedOutcome
	if err := json.Unmarshal(b, &back); err != nil || !back.AlreadyApplied || string(back.Payload) != string(out.Payload) {
		t.Fatalf("round trip = %+v, %v", back, err)
	}
	if strings.Contains(string(b), "Tier0") || strings.Contains(string(b), "Created") {
		t.Fatalf("stored outcome leaks a kernel field: %s", b)
	}
	if empty := encodeStoredOutcome(Outcome{}); strings.Contains(string(empty), "Payload") {
		t.Fatalf("an empty payload is stored as a value: %s", empty)
	}
}
