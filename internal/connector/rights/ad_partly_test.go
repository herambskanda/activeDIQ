package rights

import (
	"encoding/json"
	"os"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// partlyDelegatedStream is what the server's store test replays
// (directory/connection, TestVerifyRunWithPartlyDelegatedIdentity). UPDATE_FIXTURES=1 rewrites it.
const partlyDelegatedStream = "testdata/partly_delegated_stream.json"

// A partly delegated identity: both R3 rights, R5's and R7's Reset Password and R7's create
// computer are missing, and one root cannot be answered.
func TestPartlyDelegatedStreamFixture(t *testing.T) {
	w := familyWorld(t)
	lacking := w.root("Managed")
	_, noSD := w.f.obj("OU=NoSD,DC=lab,DC=test", "", nil, nil)
	req := request(w)
	req.ManagedRoots = []*v1.Guid{pbGuid(lacking), pbGuid(noSD)}
	req.EnabledFamilies = []v1.RightsFamily{famR3, famR5, famR7}
	got, err := w.stream(t, nil, req)
	if err != nil {
		t.Fatal(err)
	}
	var missing, unverified int
	seen := map[string]bool{}
	for _, m := range got {
		for _, f := range m.GetFindings().GetFindings() {
			if len(f.Fingerprint) != 32 || seen[string(f.Fingerprint)] {
				t.Fatalf("finding %s: fingerprint %x", f.Code, f.Fingerprint)
			}
			seen[string(f.Fingerprint)] = true
			switch f.Code {
			case CodeMissingFamily:
				missing++
			case CodeUnverifiedAD:
				unverified++
			}
		}
	}
	if missing != 5 || unverified == 0 {
		t.Fatalf("missing %d unverified %d", missing, unverified)
	}
	if os.Getenv("UPDATE_FIXTURES") != "" {
		var out []json.RawMessage
		for _, m := range got {
			b, err := protojson.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, b)
		}
		b, err := json.MarshalIndent(out, "", " ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(partlyDelegatedStream, append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(partlyDelegatedStream)
	if err != nil {
		t.Fatal(err)
	}
	var want []json.RawMessage
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if len(want) != len(got) {
		t.Fatalf("fixture has %d messages, stream %d", len(want), len(got))
	}
	for i, b := range want {
		m := &v1.VerifyConnectionResponse{}
		if err := protojson.Unmarshal(b, m); err != nil {
			t.Fatal(err)
		}
		if !proto.Equal(m, got[i]) {
			t.Fatalf("message %d drifted from the fixture", i)
		}
	}
}
