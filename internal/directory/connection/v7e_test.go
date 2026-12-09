package connection_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func v7e() connection.Finding {
	return connection.Finding{Check: "V7", Code: "v7e.identity_in_root", Kind: connection.FindingExcessiveRight,
		Severity: connection.SeverityBlock, ObjectGUID: idA, Fingerprint: fp("v7e")}
}

// V7e is not overridable: no override can be made for the run, and one that lists every other V7
// fingerprint does not qualify it.
func TestV7eNotOverridable(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newSvc(t, s)
		c := e.draft(t)
		r := overPriv("a")
		r.Findings = append(r.Findings, v7e())
		e.cl.set(r, nil)
		out, err := e.svc.Activate(context.Background(), e.a, c.ID, human("alice"))
		if !errors.Is(err, connection.ErrActivationRefused) {
			t.Fatalf("activation: %v", err)
		}
		var oe *connection.OverrideError
		if _, err := e.ack(t, c.ID, out.Verification.ID); !errors.As(err, &oe) || oe.Code != connection.ReasonNotOverridable {
			t.Fatalf("ack: %v", err)
		}
		var v connection.Verification
		if err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) (err error) {
			v, err = connection.Store{}.GetVerification(ctx, tx, c.ID, out.Verification.ID, true)
			return
		}); err != nil {
			t.Fatal(err)
		}
		// Every gate, whatever verdict or outcome the run claims.
		ov := &connection.Tier0Override{AcknowledgedFingerprints: []string{fp("a"), fp("v7e")}}
		for _, o := range []connection.Outcome{connection.OutcomeFail, connection.OutcomeWarn, connection.OutcomePass} {
			v.Outcomes["V7"] = o
			for _, verdict := range []connection.Verdict{connection.VerdictRefused, connection.VerdictPass} {
				v.Verdict = verdict
				if ok, why := connection.Qualifies(connection.KindADForest, v, ov); ok || why != connection.ReasonNotOverridable {
					t.Fatalf("%s/%s qualifies=%v %s", verdict, o, ok, why)
				}
			}
			if connection.WriteGateOpen(connection.KindADForest, &v, ov) {
				t.Fatalf("%s: write gate open", o)
			}
		}
	})
}

// An override in force covers the excess finding; the next run adds V7e and the write gate closes.
func TestV7eWriteGateOpenFalseWithOverrideInForce(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := newSvc(t, s)
		ctx := context.Background()
		c := e.draft(t)
		e.cl.set(overPriv("a"), nil)
		out, err := e.svc.Activate(ctx, e.a, c.ID, human("alice"))
		if !errors.Is(err, connection.ErrActivationRefused) {
			t.Fatalf("activation: %v", err)
		}
		if _, err := e.ack(t, c.ID, out.Verification.ID); err != nil {
			t.Fatal(err)
		}
		if err := e.activate(t, c.ID); err != nil {
			t.Fatal(err)
		}
		if h, _ := e.reg.Health(ctx, e.a, c.ID, false, time.Now()); !h.WriteGateOpen {
			t.Fatalf("control: %+v", h)
		}
		r := overPriv("a")
		r.Findings = append(r.Findings, v7e())
		e.cl.set(r, nil)
		if _, err := e.svc.Verify(ctx, e.a, c.ID, connection.KindManual, human("alice")); err != nil {
			t.Fatal(err)
		}
		if h, _ := e.reg.Health(ctx, e.a, c.ID, false, time.Now()); h.WriteGateOpen {
			t.Fatalf("v7e left the gate open: %+v", h)
		}
	})
}
