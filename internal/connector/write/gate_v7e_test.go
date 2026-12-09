package write

import (
	"testing"
	"time"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// V7e is never overridable: the override that lists every fingerprint opens an ordinary FAIL and
// not a marked one.
func TestGateBookV7eNotOpenable(t *testing.T) {
	book, err := NewGateBook(&memBaseline{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	fp := []byte("fingerprint")
	ov := &connectorv1.WriteGateOverride{AcknowledgedFingerprints: [][]byte{fp}}
	run := Run{CompletedAt: time.Now(), Verdict: connectorv1.VerificationVerdict_VERIFICATION_VERDICT_REFUSED,
		Blocking: [][]byte{fp},
		Checks: map[connectorv1.VerificationCheck]connectorv1.CheckOutcome{
			connectorv1.VerificationCheck_VERIFICATION_CHECK_V7_OVER_PRIVILEGE:   connectorv1.CheckOutcome_CHECK_OUTCOME_FAIL,
			connectorv1.VerificationCheck_VERIFICATION_CHECK_V8_READ_SUFFICIENCY: connectorv1.CheckOutcome_CHECK_OUTCOME_PASS,
		}}
	book.Complete("c", run)
	if d := book.Check("c", true, ov); !d.Open || !d.ByOverride {
		t.Fatalf("control: an acknowledged FAIL opens: %+v", d)
	}
	run.NotOverridable = true
	book.Complete("c", run)
	if d := book.Check("c", true, ov); d.Open || d.ByOverride || d.State != connectorv1.WriteGateState_WRITE_GATE_STATE_OVERPRIVILEGED {
		t.Fatalf("%+v", d)
	}
}
