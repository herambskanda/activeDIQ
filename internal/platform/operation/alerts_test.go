package operation

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const addedMember = "33333333-3333-4333-8333-333333333333"

// deferredTx answers the statements of a deferred read-back: every write touches one row, and the
// operation row is already terminal, so the cancel only audits and settle returns at once.
type deferredTx struct{ storetest.FakeTx }

func (*deferredTx) Exec(context.Context, string, ...any) (store.CommandTag, error) {
	return storetest.Affected(1), nil
}

func (*deferredTx) QueryRow(context.Context, string, ...any) store.Row { return terminalOp{} }

type terminalOp struct{}

func (terminalOp) Scan(dest ...any) error {
	*dest[6].(*[]byte) = []byte(`[]`)
	*dest[7].(*string) = string(OpSucceeded)
	*dest[11].(*[]byte) = []byte(`{}`)
	*dest[12].(*[]byte) = []byte(`{}`)
	return nil
}

type tier0Verdict struct {
	Action
	findings []step.Tier0Finding
}

func (a tier0Verdict) Verify(context.Context, step.Step, StepPlan, Outcome) (Verdict, error) {
	return Verdict{Reason: ReasonTier0AfterWrite, Tier0: a.findings}, nil
}

type captureSink struct{ got *[]audit.Event }

func (s captureSink) Append(_ context.Context, _ store.Tx, ev audit.Event) error {
	*s.got = append(*s.got, ev)
	return nil
}

func TestDeferredVerifyKeepsActionTier0Report(t *testing.T) {
	var events []audit.Event
	var alerts []Alert
	r, _ := newRunnerCfg(t, behaviour{verifyOK: true}, nil, factsFake{}, sink{}, func(c *Config) {
		c.Audit = captureSink{&events}
		c.Alerts = alertFn(func(_ tenant.ID, a Alert) { alerts = append(alerts, a) })
	})
	found := []step.Tier0Finding{{Object: addedMember, Bases: []string{"C2"}}}
	c := &claimed{
		op:  opRecord{ID: "op-1", Tenant: tenant.New(), Chain: authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}},
		act: tier0Verdict{findings: found}, d: Descriptor{AuditKind: "a.b"},
		key: step.Key{Operation: "op-1"}, plan: StepPlan{Target: authority.TargetRef{GUID: "target"}},
	}
	tx := func(ctx context.Context, fn func(context.Context, store.Tx) error) error {
		return fn(ctx, &deferredTx{})
	}
	if err := r.verifyApplied(context.Background(), c.op.Tenant, tx, c); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || len(alerts[0].Objects) != 1 || alerts[0].Objects[0].Object != addedMember || alerts[0].Source != Tier0SourceAction {
		t.Fatalf("alerts = %+v", alerts)
	}
	if len(events) != 2 {
		t.Fatalf("events = %+v", events)
	}
	for _, ev := range events { // the step's event and the cancel event carry the finding
		if v, _ := hasDetail(ev.Details, "objects"); v != addedMember+":C2" {
			t.Errorf("%s: objects = %q", ev.ID, v)
		}
	}
	if v, _ := hasDetail(events[1].Details, "alert_severity"); v != SeverityCritical {
		t.Fatalf("cancel event = %+v", events[1].Details)
	}
}

func TestRegistryRefusesDirectoryPlatformAction(t *testing.T) {
	d := Descriptor{ID: "a.b.c", Version: 1, Permission: "a.b.c", ScopeClass: authz.ScopeTenant, Input: "#/x", AuditKind: "a.b", Target: TargetAD,
		Reversibility: Reversible, StepUp: true, PlatformAudit: true}
	if err := d.validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
	d.Target = TargetStore
	if err := d.validate(); err != nil {
		t.Fatal(err)
	}
}

// refusingAlerter refuses every insert and remembers what it was asked to write.
type refusingAlerter struct{ got []Alert }

func (a *refusingAlerter) Alert(_ context.Context, _ store.Tx, _ tenant.ID, x Alert) error {
	a.got = append(a.got, x)
	return errors.New("no room")
}

// A failed alert insert is tried again with a minimal row. A platform Action then fails: its write and
// its record do not commit without the alert, and it can be resubmitted.
func TestPlatformActionFailsWithoutItsAlert(t *testing.T) {
	al := &refusingAlerter{}
	r, db := newRunnerCfg(t, behaviour{verifyOK: true, desc: platformDesc(false)}, nil, factsFake{}, sink{}, func(c *Config) {
		c.PlatformAudit, c.Alerts = platformSink{}, al
	})
	if _, err := r.RunStore(context.Background(), platformReq()); !errors.Is(err, errAlertInsert) {
		t.Fatalf("err = %v", err)
	}
	if len(db.writes) != 0 {
		t.Fatalf("writes = %v", db.writes)
	}
	for _, ev := range db.committed {
		if ev.Outcome == audit.Success {
			t.Fatalf("committed %+v", ev)
		}
	}
	if len(al.got) != 2 || al.got[0].Principal == "" || al.got[1].Principal != "" || al.got[1].Key != al.got[0].Key {
		t.Fatalf("alerts = %+v", al.got)
	}
}

func TestGateErrorAlertSync(t *testing.T) {
	var alerts []Alert
	r, db := newRunnerCfg(t, behaviour{verifyOK: true}, nil, factsFake{}, sink{}, func(c *Config) {
		c.Gate = gateFake{err: errors.New("down")}
		c.Alerts = alertFn(func(_ tenant.ID, a Alert) { alerts = append(alerts, a) })
	})
	if _, err := r.RunStore(context.Background(), req()); !errors.Is(err, errGate) {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Reason != ReasonGateError || len(db.committed) != 1 {
		t.Fatalf("alerts=%+v events=%+v", alerts, db.committed)
	}
	if v, _ := hasDetail(db.committed[0].Details, "alert_reason"); v != ReasonGateError {
		t.Fatalf("details = %+v", db.committed[0].Details)
	}
}

// A step with no stored credential may not name a dc (requireCredentialDetail), and the cancel commits.
func TestTier0CancelEventNoCredential(t *testing.T) {
	var events []audit.Event
	r, _ := newRunnerCfg(t, behaviour{verifyOK: true}, nil, factsFake{}, sink{}, func(c *Config) { c.Audit = captureSink{&events} })
	c := &claimed{key: step.Key{Operation: "op-1"}, dc: "dc1", plan: StepPlan{Target: authority.TargetRef{GUID: "target"}}}
	none := func(context.Context, store.Tx, Alert) error { return nil }
	if err := r.cancelOnTier0(context.Background(), &deferredTx{}, tenant.New(), c,
		&tier0Report{dc: "dc1", source: Tier0SourceServer}, false, none); err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %+v", events)
	}
	if _, ok := hasDetail(events[0].Details, "dc"); ok {
		t.Fatalf("dc without a credential: %+v", events[0].Details)
	}
	if v, _ := hasDetail(events[0].Details, "finding_dc"); v != "dc1" {
		t.Fatalf("details = %+v", events[0].Details)
	}
}

// The resume path's gate error is audited and alerted in one transaction.
func TestRecordGateErrorAuditsAndAlerts(t *testing.T) {
	var alerts []Alert
	r, db := newRunnerCfg(t, behaviour{verifyOK: true}, nil, factsFake{}, sink{}, func(c *Config) {
		c.Alerts = alertFn(func(_ tenant.ID, a Alert) { alerts = append(alerts, a) })
	})
	op := opRecord{ID: "op-1", Chain: authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}}
	if err := r.recordGateError(context.Background(), tenant.New(), op); err != nil {
		t.Fatal(err)
	}
	if len(alerts) != 1 || alerts[0].Reason != ReasonGateError || alerts[0].Operation != "op-1" || len(db.committed) != 1 ||
		db.committed[0].Kind != KindOperationGateError {
		t.Fatalf("alerts=%+v events=%+v", alerts, db.committed)
	}
	if v, _ := hasDetail(db.committed[0].Details, "alert_reason"); v != ReasonGateError {
		t.Fatalf("details = %+v", db.committed[0].Details)
	}
}
