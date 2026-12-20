package operation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// chainedSink runs the real chainer's checks. The fake transaction is not a store transaction, so an
// event that passes them stops at ErrNotStoreTx.
type chainedSink struct{ got *[]audit.Event }

func (s chainedSink) Append(ctx context.Context, tx store.Tx, ev audit.Event) error {
	if err := (&audit.Chainer{}).Append(ctx, tx, ev); !errors.Is(err, store.ErrNotStoreTx) {
		return err
	}
	*s.got = append(*s.got, ev)
	return nil
}

// chainedTx is deferredTx with an initiator the audit chain accepts.
type chainedTx struct{ deferredTx }

func (*chainedTx) QueryRow(context.Context, string, ...any) store.Row { return initiatedOp{} }

type initiatedOp struct{}

func (initiatedOp) Scan(dest ...any) error {
	*dest[4].(*authority.PrincipalID) = "alice"
	*dest[5].(*string) = string(authority.Human)
	return terminalOp{}.Scan(dest...)
}

type verdictAction struct {
	Action
	v Verdict
}

func (a verdictAction) Verify(context.Context, step.Step, StepPlan, Outcome) (Verdict, error) {
	return a.v, nil
}

// A finding, a DC name or a Verify reason from a faulty Action or connector must not cost the outcome,
// the cancel or the alert: the chain refuses invalid UTF-8 and the step row has a CHECK on its reason.
func TestHostileVerdictCannotBlockTheTier0Record(t *testing.T) {
	const bad = "CN=\x00\xff"
	good := "22222222-2222-4222-8222-222222222222"
	found := []step.Tier0Finding{{Object: bad, Bases: []string{"junk\xff", "C2", bad}}, {Object: good}}
	for range 300 {
		found = append(found, step.Tier0Finding{Object: good, Bases: []string{"C2"}})
	}
	for _, reason := range []string{ReasonTier0AfterWrite, bad} {
		var events []audit.Event
		r, _ := newRunnerCfg(t, behaviour{verifyOK: true}, nil, factsFake{}, sink{}, func(c *Config) { c.Audit = chainedSink{&events} })
		c := &claimed{
			op: opRecord{ID: "op-1", Tenant: tenant.New(), Pins: authority.Pins{"nc": bad},
				Chain: authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}},
			act: verdictAction{v: Verdict{Reason: reason, Tier0: found}}, d: Descriptor{AuditKind: "a.b"},
			key: step.Key{Operation: "op-1"}, plan: StepPlan{Target: authority.TargetRef{GUID: good, NC: "nc"}},
		}
		tx := func(ctx context.Context, fn func(context.Context, store.Tx) error) error {
			return fn(ctx, &chainedTx{})
		}
		if err := r.verifyApplied(context.Background(), c.op.Tenant, tx, c); err != nil {
			t.Fatalf("reason %q: %v", reason, err)
		}
		if reason == bad {
			if len(events) != 1 || events[0].Reason != "verify_failed" {
				t.Fatalf("events = %+v", events)
			}
			continue
		}
		if len(events) != 2 {
			t.Fatalf("events = %+v", events)
		}
		for _, ev := range events {
			objects, _ := hasDetail(ev.Details, "objects")
			if !strings.HasPrefix(objects, "invalid:unclassified,C2;"+good+":unclassified;") {
				t.Errorf("%s: objects = %.120q", ev.ID, objects)
			}
			if n := strings.Count(objects, ";") + 1; n != MaxFindings {
				t.Errorf("%s: %d findings", ev.ID, n)
			}
			if v, _ := hasDetail(ev.Details, "objects_omitted"); v != "102" {
				t.Errorf("%s: objects_omitted = %q", ev.ID, v)
			}
			for _, d := range ev.Details {
				if !utf8.ValidString(d.Value) || strings.ContainsRune(d.Value, 0) {
					t.Errorf("%s: %s = %q", ev.ID, d.Key, d.Value)
				}
			}
		}
	}
}

// An outranked Verify reason is kept in the detail, so it is checked like any other.
func TestHostileOtherReasonIsNotKept(t *testing.T) {
	if got := cleanReason("CN=\x00\xff"); got != "verify_failed" {
		t.Fatalf("cleanReason = %q", got)
	}
	for _, s := range []string{"", "scope_changed", ReasonTier0AfterWrite} {
		if got := cleanReason(s); got != s {
			t.Fatalf("cleanReason(%q) = %q", s, got)
		}
	}
}
