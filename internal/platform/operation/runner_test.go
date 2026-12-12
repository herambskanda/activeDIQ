package operation

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// fakeDB models transaction semantics: events appended in a transaction exist only if it commits.
type fakeDB struct {
	committed []audit.Event
	platform  []audit.Event // committed platform-chain records
	writes    []string      // committed store writes
	txs       int
	failOpen  int // the next n transactions fail to open (a lock_timeout stand-in)
	readOnly  int
}

func (d *fakeDB) WithTenant(ctx context.Context, id tenant.ID, fn func(context.Context, store.Tx) error) error {
	if id.IsZero() {
		return store.ErrNoTenant
	}
	if d.failOpen > 0 {
		d.failOpen--
		return errors.New("lock timeout")
	}
	d.txs++
	tx := &storetest.FakeTx{}
	if err := fn(ctx, tx); err != nil {
		return err // rollback: tx.events and tx.writes are dropped
	}
	for _, e := range tx.Records {
		if p, ok := e.(platformRec); ok {
			d.platform = append(d.platform, p.Event)
			continue
		}
		d.committed = append(d.committed, e.(audit.Event))
	}
	d.writes = append(d.writes, tx.Writes...)
	if tx.ReadOnly {
		d.readOnly++
	}
	return nil
}

type sink struct{ fail bool }

func (s sink) Append(_ context.Context, tx store.Tx, ev audit.Event) error {
	if s.fail {
		return errors.New("chain unavailable")
	}
	if err := ev.Validate(); err != nil {
		return err
	}
	ft := tx.(*storetest.FakeTx)
	ft.Records = append(ft.Records, ev)
	return nil
}

type authzFake struct {
	deny    map[authority.PrincipalID]bool // principals refused
	denyAt2 map[[2]string]bool             // (principal, target GUID) pairs refused
	denyAt  atomic.Int32                   // refuse starting at the nth Authorize call (1-based), 0 = never
	calls   atomic.Int32
}

func (*authzFake) FactsQuery(_ authority.Chain, _ authz.Permission, t authority.TargetRef) authority.FactsQuery {
	return authority.FactsQuery{Target: t}
}
func (a *authzFake) Authorize(_ context.Context, c authority.Chain, _ authz.Permission, tr authority.TargetRef, _ authority.Facts) error {
	n := a.calls.Add(1)
	if a.denyAt2[[2]string{string(c.Requester.ID), tr.GUID}] {
		return fmt.Errorf("%w: not in scope", authority.ErrDenied)
	}
	if a.deny[c.Requester.ID] || (a.denyAt.Load() > 0 && n >= a.denyAt.Load()) {
		return fmt.Errorf("%w: not in scope", authority.ErrDenied)
	}
	return nil
}

type factsFake struct {
	tier0   bool
	err     error
	errOn   map[string]bool // target GUIDs whose facts are unavailable
	tier0On map[string]bool // target GUIDs that are Tier-0
}

func (f factsFake) Facts(_ context.Context, _ authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	if f.errOn[q.Target.GUID] {
		return authority.Facts{}, errors.New("facts down")
	}
	return authority.Facts{Exists: true, Tier0: f.tier0 || f.tier0On[q.Target.GUID]}, f.err
}

type in struct{ Name string }
type payload struct{ Row string }
type out struct{ Row string }

type behaviour struct {
	applyErr error
	verifyOK bool
	applied  *int
	onApply  func(step.Step)
	plan     func() []TypedStep[payload]
	class    Reversibility
	onPlan   func(PlanContext)
	desc     func(*Descriptor)
	template string // when set, Plan asks pc.Templates about it first and returns the refusal
}

func (b behaviour) action(t *testing.T, db *fakeDB) Action {
	if b.applied == nil {
		b.applied = new(int)
	}
	d := Descriptor{ID: "settings.thing.set", Version: 1, Permission: "settings.thing.set", ScopeClass: authz.ScopeTenant,
		Input: "#/components/schemas/Thing", Target: TargetStore, Reversibility: Irreversible, AuditKind: "settings.thing.changed"}
	if b.desc != nil {
		b.desc(&d)
	}
	a, err := Define(Typed[in, payload, out]{
		Descriptor: d,
		Plan: func(ctx context.Context, pc PlanContext, i in) ([]TypedStep[payload], error) {
			if b.onPlan != nil {
				b.onPlan(pc)
			}
			if b.template != "" {
				if err := pc.Templates.CheckTemplate(ctx, "settings.thing.set", b.template); err != nil {
					return nil, err
				}
			}
			if b.plan != nil {
				return b.plan(), nil
			}
			cls := b.class
			if cls == "" {
				cls = Reversible
			}
			return []TypedStep[payload]{{
				Plan: StepPlan{Target: authority.TargetRef{GUID: "row-1", Class: "thing"}, Kind: "set", Reversibility: cls,
					Diff: []Change{{Attribute: "name", Before: []string{"old"}, After: []string{i.Name}}, {Attribute: "token", Secret: true, Before: []string{"s1"}, After: []string{"s2"}}}},
				Payload: payload{Row: "row-1"},
			}}, nil
		},
		Apply: func(_ context.Context, s step.Step, p TypedStep[payload]) (out, error) {
			if b.onApply != nil {
				b.onApply(s)
			}
			if err := s.Valid(); err != nil {
				return out{}, err
			}
			if b.applyErr != nil {
				return out{}, b.applyErr
			}
			*b.applied++
			ft := s.Tx().(*storetest.FakeTx)
			ft.Writes = append(ft.Writes, p.Payload.Row)
			return out{Row: p.Payload.Row}, nil
		},
		Verify: func(context.Context, step.Step, TypedStep[payload], out) (Verdict, error) {
			if b.verifyOK {
				return Verdict{OK: true}, nil
			}
			return Verdict{Reason: "mismatch"}, nil
		},
		Inverse: func(TypedStep[payload], out) (in, error) { return in{}, ErrIrreversible },
	})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func newRunner(t *testing.T, b behaviour, az *authzFake, f LiveFacts, s sink) (*Runner, *fakeDB) {
	t.Helper()
	return newRunnerCfg(t, b, az, f, s, nil)
}

func newRunnerCfg(t *testing.T, b behaviour, az *authzFake, f LiveFacts, s sink, tune func(*Config)) (*Runner, *fakeDB) {
	t.Helper()
	db := &fakeDB{}
	reg, err := NewRegistry(b.action(t, db))
	if err != nil {
		t.Fatal(err)
	}
	if az == nil {
		az = &authzFake{}
	}
	cfg := Config{SecretAttr: testSecretAttr, DB: db, Audit: s, Authz: az, Registry: reg, Facts: f,
		Now: func() time.Time { return time.Unix(1_700_000_000, 0) }}
	if tune != nil {
		tune(&cfg)
	}
	r, err := NewRunner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.sleep = func(time.Duration) {}
	return r, db
}

func req() Request {
	return Request{Tenant: tenant.New(), Operation: "op-1", Action: "settings.thing.set", Input: Input(`{"Name":"new"}`),
		Actor: authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}}
}

func TestHoldsMinter(t *testing.T) {
	if !HoldsMinter() {
		t.Fatal("operation does not hold the minter")
	}
	if _, err := step.TakeMinter(); !errors.Is(err, step.ErrMinterTaken) {
		t.Fatalf("a second taker got the minter: %v", err)
	}
}

func TestSuccessWritesAndRecordsOneEvent(t *testing.T) {
	r, db := newRunner(t, behaviour{verifyOK: true}, nil, factsFake{}, sink{})
	res, err := r.RunStore(context.Background(), req())
	if err != nil {
		t.Fatal(err)
	}
	if len(db.writes) != 1 || len(db.committed) != 1 || len(res.Steps) != 1 {
		t.Fatalf("writes=%v events=%d steps=%d", db.writes, len(db.committed), len(res.Steps))
	}
	ev := db.committed[0]
	if ev.Outcome != audit.Success || ev.Kind != "settings.thing.changed" || ev.PlanHash != res.PlanHash || ev.PlanHash == "" {
		t.Fatalf("event = %+v", ev)
	}
	if db.readOnly != 1 {
		t.Fatalf("plan transaction READ ONLY statements = %d", db.readOnly)
	}
	for _, c := range ev.Changes {
		if c.Secret && (c.Before != nil || c.After != nil) {
			t.Fatal("secret value reached the audit event")
		}
	}
}

func TestApplyFailureRollsBackAndRecordsFailure(t *testing.T) {
	r, db := newRunner(t, behaviour{applyErr: errors.New("boom"), verifyOK: true}, nil, factsFake{}, sink{})
	_, err := r.RunStore(context.Background(), req())
	if err == nil {
		t.Fatal("no error")
	}
	if len(db.writes) != 0 {
		t.Fatalf("a failed write committed: %v", db.writes)
	}
	if len(db.committed) != 1 || db.committed[0].Outcome != audit.Failure || db.committed[0].Reason != "apply_failed" {
		t.Fatalf("events = %+v", db.committed)
	}
	if strings.Contains(db.committed[0].Reason, "boom") {
		t.Fatal("error text leaked into the event reason")
	}
}

func TestVerifyMismatchRollsBackAndRecordsFailure(t *testing.T) {
	r, db := newRunner(t, behaviour{verifyOK: false}, nil, factsFake{}, sink{})
	_, err := r.RunStore(context.Background(), req())
	if !errors.Is(err, ErrVerify) || len(db.writes) != 0 {
		t.Fatalf("err=%v writes=%v", err, db.writes)
	}
	if len(db.committed) != 1 || db.committed[0].Reason != "verify_failed" || db.committed[0].Outcome != audit.Failure {
		t.Fatalf("events = %+v", db.committed)
	}
}

func TestDeniedAtPlanWritesNothingAndRecordsDenial(t *testing.T) {
	applied := 0
	az := &authzFake{deny: map[authority.PrincipalID]bool{"alice": true}}
	r, db := newRunner(t, behaviour{verifyOK: true, applied: &applied}, az, factsFake{}, sink{})
	_, err := r.RunStore(context.Background(), req())
	if !errors.Is(err, ErrDenied) || applied != 0 || len(db.writes) != 0 {
		t.Fatalf("err=%v applied=%d", err, applied)
	}
	if len(db.committed) != 1 || db.committed[0].Outcome != audit.Denied {
		t.Fatalf("events = %+v", db.committed)
	}
}

func TestRoleLostBetweenPlanAndApplyIsRefusedAtApply(t *testing.T) {
	applied := 0
	az := &authzFake{}
	az.denyAt.Store(2) // 1st call = Plan check, 2nd = the Apply-time re-check
	r, db := newRunner(t, behaviour{verifyOK: true, applied: &applied}, az, factsFake{}, sink{})
	_, err := r.RunStore(context.Background(), req())
	if !errors.Is(err, ErrDenied) || applied != 0 || len(db.writes) != 0 {
		t.Fatalf("err=%v applied=%d writes=%v", err, applied, db.writes)
	}
	if len(db.committed) != 1 || db.committed[0].Outcome != audit.Denied || db.committed[0].Reason != "denied" {
		t.Fatalf("events = %+v", db.committed)
	}
}

func TestTier0AndUnreadableFactsAreRefused(t *testing.T) {
	for name, f := range map[string]factsFake{"tier0": {tier0: true}, "facts error": {err: errors.New("dc down")}} {
		applied := 0
		r, db := newRunner(t, behaviour{verifyOK: true, applied: &applied}, nil, f, sink{})
		_, err := r.RunStore(context.Background(), req())
		if !errors.Is(err, ErrDenied) || applied != 0 {
			t.Errorf("%s: err=%v applied=%d", name, err, applied)
		}
		if len(db.committed) != 1 || db.committed[0].Outcome != audit.Denied {
			t.Errorf("%s: events = %+v", name, db.committed)
		}
	}
}

func TestSmuggledStepIsDeadAfterApply(t *testing.T) {
	var kept step.Step
	//fitness:allow-step-escape proves a smuggled copy is dead after Apply (O1 is the static half)
	r, _ := newRunner(t, behaviour{verifyOK: true, onApply: func(s step.Step) { kept = s }}, nil, factsFake{}, sink{})
	if _, err := r.RunStore(context.Background(), req()); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(kept.Valid(), step.ErrRevoked) || kept.Tx() != nil {
		t.Fatalf("a copy of the step survived: %v", kept.Valid())
	}
}

func TestOutcomeRecordRetriesThenSurfacesErrRecord(t *testing.T) {
	r, db := newRunner(t, behaviour{applyErr: errors.New("boom"), verifyOK: true}, nil, factsFake{}, sink{})
	// transaction 1 is the plan, transaction 2 the business one; fail the next two record attempts
	db.failOpen = 0
	calls := 0
	rdb := &flaky{fakeDB: db, failFrom: 3, failCount: 2, calls: &calls}
	r.cfg.DB = rdb
	_, err := r.RunStore(context.Background(), req())
	if err == nil || errors.Is(err, ErrRecord) {
		t.Fatalf("err = %v (two failed record attempts then success must return only the cause)", err)
	}
	if len(db.committed) != 1 {
		t.Fatalf("events = %d, want exactly one under one event ID", len(db.committed))
	}
	// every attempt fails: ErrRecord is surfaced
	r2, _ := newRunner(t, behaviour{applyErr: errors.New("boom"), verifyOK: true}, nil, factsFake{}, sink{})
	calls = 0
	r2.cfg.DB = &flaky{fakeDB: &fakeDB{}, failFrom: 3, failCount: 100, calls: &calls}
	_, err = r2.RunStore(context.Background(), req())
	if !errors.Is(err, ErrRecord) {
		t.Fatalf("err = %v, want ErrRecord", err)
	}
}

// flaky fails transactions number failFrom.. failFrom+failCount-1 before they open.
type flaky struct {
	*fakeDB
	failFrom, failCount int
	calls               *int
}

func (f *flaky) WithTenant(ctx context.Context, id tenant.ID, fn func(context.Context, store.Tx) error) error {
	*f.calls++
	if *f.calls >= f.failFrom && *f.calls < f.failFrom+f.failCount {
		return errors.New("lock timeout")
	}
	return f.fakeDB.WithTenant(ctx, id, fn)
}

func TestAuditAppendFailureRollsBackTheChange(t *testing.T) {
	r, db := newRunner(t, behaviour{verifyOK: true}, nil, factsFake{}, sink{fail: true})
	_, err := r.RunStore(context.Background(), req())
	if err == nil || len(db.writes) != 0 {
		t.Fatalf("err=%v writes=%v: a change committed without its event", err, db.writes)
	}
}

func TestPlanContractViolations(t *testing.T) {
	cases := map[string]func() []TypedStep[payload]{
		"no kind":  func() []TypedStep[payload] { return []TypedStep[payload]{{Plan: StepPlan{Reversibility: Reversible}}} },
		"no class": func() []TypedStep[payload] { return []TypedStep[payload]{{Plan: StepPlan{Kind: "set"}}} },
	}
	for name, plan := range cases {
		r, db := newRunner(t, behaviour{verifyOK: true, plan: plan}, nil, factsFake{}, sink{})
		_, err := r.RunStore(context.Background(), req())
		if !errors.Is(err, ErrInvalid) || len(db.writes) != 0 {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	// a Descriptor that says Reversible must not get an Irreversible step
	d := Descriptor{ID: "settings.thing.set", Version: 1, Permission: "p", ScopeClass: authz.ScopeTenant, Input: "i", Target: TargetStore, Reversibility: Reversible, AuditKind: "k"}
	a, _ := Define(Typed[in, payload, out]{Descriptor: d,
		Plan: func(context.Context, PlanContext, in) ([]TypedStep[payload], error) {
			return []TypedStep[payload]{{Plan: StepPlan{Kind: "set", Reversibility: Irreversible}}}, nil
		},
		Apply: func(context.Context, step.Step, TypedStep[payload]) (out, error) { return out{}, nil },
		Verify: func(context.Context, step.Step, TypedStep[payload], out) (Verdict, error) {
			return Verdict{OK: true}, nil
		},
		Inverse: func(TypedStep[payload], out) (in, error) { return in{}, nil }})
	reg, _ := NewRegistry(a)
	db := &fakeDB{}
	r, _ := NewRunner(Config{SecretAttr: testSecretAttr, DB: db, Audit: sink{}, Authz: &authzFake{}, Registry: reg})
	if _, err := r.RunStore(context.Background(), req()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

func TestNoStepsIsNoChange(t *testing.T) {
	r, db := newRunner(t, behaviour{verifyOK: true, plan: func() []TypedStep[payload] { return nil }}, nil, factsFake{}, sink{})
	res, err := r.RunStore(context.Background(), req())
	if err != nil || !res.NoChange || len(db.writes) != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

type gateFake struct {
	route Route
	err   error
}

func (gateFake) ID() GateID                                          { return "fake" }
func (g gateFake) Route(context.Context, PlanSummary) (Route, error) { return g.route, g.err }

func TestGateFailsClosed(t *testing.T) {
	cases := map[string]gateFake{
		"error":   {err: errors.New("down")},
		"hold":    {route: Route{Kind: RouteHold, Ref: "r1"}},
		"deny":    {route: Route{Kind: RouteDeny}},
		"garbage": {route: Route{Kind: "maybe"}},
	}
	for name, g := range cases {
		applied := 0
		r, db := newRunner(t, behaviour{verifyOK: true, applied: &applied}, nil, factsFake{}, sink{})
		r.cfg.Gate = g
		_, err := r.RunStore(context.Background(), req())
		if err == nil || applied != 0 || len(db.writes) != 0 {
			t.Errorf("%s: err=%v applied=%d", name, err, applied)
		}
		if len(db.committed) != 1 || db.committed[0].Outcome == audit.Success {
			t.Errorf("%s: events=%+v", name, db.committed)
		}
	}
}

func TestStepUpRequired(t *testing.T) {
	applied := 0
	b := behaviour{verifyOK: true, applied: &applied}
	db := &fakeDB{}
	a := b.action(t, db).(defined[in, payload, out])
	a.t.Descriptor.StepUp = true
	reg, _ := NewRegistry(a)
	r, _ := NewRunner(Config{SecretAttr: testSecretAttr, DB: db, Audit: sink{}, Authz: &authzFake{}, Registry: reg})
	rq := req()
	if _, err := r.RunStore(context.Background(), rq); !errors.Is(err, ErrDenied) || applied != 0 {
		t.Fatalf("err=%v", err)
	}
	rq.FreshStepUp = true
	if _, err := r.RunStore(context.Background(), rq); err != nil {
		t.Fatal(err)
	}
}

// TM-D30: StepUpWhen over the validated Input, through the same RunStore path as the static flag.
func TestStepUpWhen(t *testing.T) {
	run := func(pred func(Input) (bool, error), name string, fresh bool) (error, int) {
		applied := 0
		db := &fakeDB{}
		a := behaviour{verifyOK: true, applied: &applied}.action(t, db).(defined[in, payload, out])
		a.t.Descriptor.StepUpWhen = pred
		reg, err := NewRegistry(a)
		if err != nil {
			t.Fatal(err)
		}
		r, _ := NewRunner(Config{SecretAttr: testSecretAttr, DB: db, Audit: sink{}, Authz: &authzFake{}, Registry: reg})
		rq := req()
		rq.Input = Input(`{"Name":"` + name + `"}`)
		rq.FreshStepUp = fresh
		_, err = r.RunStore(context.Background(), rq)
		return err, applied
	}
	external := func(i Input) (bool, error) { return strings.Contains(string(i), "ext"), nil }
	if err, n := run(external, "ext", false); !errors.Is(err, ErrDenied) || n != 0 {
		t.Errorf("predicate true, no step-up: err=%v applied=%d", err, n)
	}
	if err, n := run(external, "ext", true); err != nil || n != 1 {
		t.Errorf("predicate true, fresh: err=%v applied=%d", err, n)
	}
	if err, n := run(external, "internal", false); err != nil || n != 1 {
		t.Errorf("predicate false: err=%v applied=%d", err, n)
	}
	boom := func(Input) (bool, error) { return false, errors.New("boom") }
	if err, n := run(boom, "internal", false); !errors.Is(err, ErrDenied) || n != 0 {
		t.Errorf("predicate error must fail closed: err=%v applied=%d", err, n)
	}
	if err, n := run(boom, "internal", true); err != nil || n != 1 {
		t.Errorf("predicate error, fresh: err=%v applied=%d", err, n)
	}
}

func TestNeedsStepUp(t *testing.T) {
	yes := func(Input) (bool, error) { return true, nil }
	no := func(Input) (bool, error) { return false, nil }
	cases := map[string]struct {
		d    Descriptor
		in   Input
		want bool
	}{
		"static false":            {Descriptor{}, Input(`{}`), false},
		"static true":             {Descriptor{StepUp: true}, nil, true},
		"predicate true":          {Descriptor{StepUpWhen: yes}, Input(`{}`), true},
		"predicate false":         {Descriptor{StepUpWhen: no}, Input(`{}`), false},
		"error is required":       {Descriptor{StepUpWhen: func(Input) (bool, error) { return false, errors.New("x") }}, Input(`{}`), true},
		"panic is required":       {Descriptor{StepUpWhen: func(Input) (bool, error) { panic("x") }}, Input(`{}`), true},
		"no input is required":    {Descriptor{StepUpWhen: no}, nil, true},
		"empty input is required": {Descriptor{StepUpWhen: no}, Input{}, true},
	}
	for name, c := range cases {
		if got := c.d.NeedsStepUp(c.in); got != c.want {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
}

// A predicate gets a copy of the Input: one that writes to its argument must not change the bytes
// Plan plans and the kernel persists (TM-D30 SX-3).
func TestNeedsStepUpPredicateCannotMutateInput(t *testing.T) {
	d := Descriptor{StepUpWhen: func(in Input) (bool, error) {
		for i := range in {
			in[i] = 'x'
		}
		return false, nil
	}}
	in := Input(`{"to":"x@evil.example"}`)
	want := string(in)
	d.NeedsStepUp(in)
	if string(in) != want {
		t.Fatalf("predicate changed the caller's Input: %s", in)
	}
}

func TestKernelHoldStepUpWhen(t *testing.T) {
	token := authority.Chain{Requester: authority.Principal{ID: "t", Kind: authority.APIToken}}
	d := Descriptor{StepUpWhen: func(i Input) (bool, error) { return string(i) == "yes", nil }}
	for name, c := range map[string]struct {
		in    Input
		fresh bool
		want  HoldReason
	}{
		"true, token":  {Input("yes"), false, HoldStepUp},
		"true, fresh":  {Input("yes"), true, HoldNone},
		"false, token": {Input("no"), false, HoldNone},
		"no input":     {nil, false, HoldStepUp},
	} {
		got := kernelHold(holdInput{d: d, input: c.in, req: Request{Actor: token, FreshStepUp: c.fresh}})
		if got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestRequestAndTargetValidation(t *testing.T) {
	r, db := newRunner(t, behaviour{verifyOK: true}, nil, factsFake{}, sink{})
	bad := req()
	bad.Actor = authority.Chain{}
	if _, err := r.RunStore(context.Background(), bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no requester: %v", err)
	}
	bad = req()
	bad.Action = "nope.nope.nope"
	if _, err := r.RunStore(context.Background(), bad); !errors.Is(err, ErrUnknown) {
		t.Fatalf("unknown: %v", err)
	}
	if db.txs != 0 {
		t.Fatal("a rejected request opened a transaction")
	}
	dir := Descriptor{ID: "objects.user.create", Version: 1, Permission: "p", ScopeClass: authz.ScopeTenant, Input: "i", Target: TargetAD, Reversibility: Reversible, AuditKind: "k"}
	a, _ := Define(Typed[in, payload, out]{Descriptor: dir, Addressed: func(in) []AddressedRef { return nil },
		Plan:  func(context.Context, PlanContext, in) ([]TypedStep[payload], error) { return nil, nil },
		Apply: func(context.Context, step.Step, TypedStep[payload]) (out, error) { return out{}, nil },
		Verify: func(context.Context, step.Step, TypedStep[payload], out) (Verdict, error) {
			return Verdict{OK: true}, nil
		},
		Inverse: func(TypedStep[payload], out) (in, error) { return in{}, nil },
		Observe: func(context.Context, authority.Pins, TypedStep[payload], time.Time) (Observation, error) {
			return ObservedBefore, nil
		}})
	reg, _ := NewRegistry(a)
	r2, _ := NewRunner(Config{SecretAttr: testSecretAttr, DB: db, Audit: sink{}, Authz: &authzFake{}, Registry: reg})
	rq := req()
	rq.Action = "objects.user.create"
	if _, err := r2.RunStore(context.Background(), rq); !errors.Is(err, ErrTarget) {
		t.Fatalf("directory action on the store runner: %v", err)
	}
}

func TestRegistry(t *testing.T) {
	b := behaviour{verifyOK: true}
	a := b.action(t, nil)
	if _, err := NewRegistry(a, a); !errors.Is(err, ErrInvalid) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := NewRegistry(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("nil: %v", err)
	}
	reg, _ := NewRegistry(a)
	if c := reg.Catalogue(); len(c) != 1 || c[0].ID != "settings.thing.set" {
		t.Fatalf("catalogue = %+v", c)
	}
	bad := a.Describe()
	for name, mut := range map[string]func(*Descriptor){
		"id":         func(d *Descriptor) { d.ID = "x" },
		"version":    func(d *Descriptor) { d.Version = 0 },
		"permission": func(d *Descriptor) { d.Permission = "" },
		"schema":     func(d *Descriptor) { d.Input = "" },
		"audit kind": func(d *Descriptor) { d.AuditKind = "" },
		"class":      func(d *Descriptor) { d.Reversibility = "" },
		"target":     func(d *Descriptor) { d.Target = "" },
		"step-up flag and predicate": func(d *Descriptor) {
			d.StepUp, d.StepUpWhen = true, func(Input) (bool, error) { return true, nil }
		},
	} {
		d := bad
		mut(&d)
		if err := d.validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := Define(Typed[in, payload, out]{Descriptor: bad}); !errors.Is(err, ErrInvalid) {
		t.Errorf("Define without functions: %v", err)
	}
}

// pinsFacts records the pins every Facts call was made with.
type pinsFacts struct{ got *[]authority.Pins }

func (p pinsFacts) Facts(_ context.Context, pins authority.Pins, _ authority.FactsQuery) (authority.Facts, error) {
	*p.got = append(*p.got, pins)
	return authority.Facts{Exists: true}, nil
}

// A Store run reads facts with no pins (storePinned, R-STORE); Plan still gets its own copy of the pin map.
func TestStoreRunGateAndPlanReadFactsWithoutPins(t *testing.T) {
	pins := authority.Pins{"nc-1": "dc1.example"}
	var got []authority.Pins
	var planPins authority.Pins
	b := behaviour{verifyOK: true, onPlan: func(pc PlanContext) {
		planPins = pc.Pins
		pc.Pins["nc-1"] = "mutated" // Plan's copy must not alias the request's
	}}
	r, _ := newRunner(t, b, nil, pinsFacts{&got}, sink{})
	rq := req()
	rq.Pins = pins
	if _, err := r.RunStore(context.Background(), rq); err != nil {
		t.Fatal(err)
	}
	if planPins["nc-1"] != "mutated" || pins["nc-1"] != "dc1.example" {
		t.Fatalf("PlanContext.Pins missing or aliases the request: plan=%v req=%v", planPins, pins)
	}
	if len(got) == 0 {
		t.Fatal("facts were never read")
	}
	for i, p := range got {
		if len(p) != 0 {
			t.Errorf("facts read %d on pins %v, a Store run holds none", i, p)
		}
	}
}

func TestDirectoryGateRefusesAnNCWithoutAPin(t *testing.T) {
	for name, tc := range map[string]struct {
		nc   authority.NamingContextID
		pins authority.Pins
		ok   bool
	}{
		"pinned":      {"nc-1", authority.Pins{"nc-1": "dc1"}, true},
		"unpinned NC": {"nc-1", authority.Pins{"nc-2": "dc2"}, false},
		"nil pins":    {"nc-1", nil, false},
		"empty NC":    {"", authority.Pins{"nc-1": "dc1"}, false},
	} {
		var got []authority.Pins
		r, _ := newRunner(t, behaviour{verifyOK: true}, nil, pinsFacts{&got}, sink{})
		u := &run{r: r, d: Descriptor{Target: TargetAD, Permission: "p"}, req: Request{Pins: tc.pins}}
		_, err := u.authorise(context.Background(), authority.TargetRef{GUID: "g", Class: "user", NC: tc.nc})
		if tc.ok {
			if err != nil || len(got) != 1 || got[0]["nc-1"] != "dc1" {
				t.Errorf("%s: err=%v got=%v", name, err, got)
			}
			continue
		}
		if !errors.Is(err, ErrDenied) || len(got) != 0 {
			t.Errorf("%s: err=%v facts reads=%d, want a denial before any read", name, err, len(got))
		}
	}
}

// A Store run has no DC pin (storePinned, rule R-STORE): Plan's reads reach the port with no pins, whatever
// pins the request carried, and the request's map is not aliased.
func TestStorePlanFactsCarryNoPins(t *testing.T) {
	pins := authority.Pins{"nc-1": "dc1.example"}
	var got []authority.Pins
	var planErr error
	b := behaviour{verifyOK: true, onPlan: func(pc PlanContext) {
		_, planErr = pc.Facts.Facts(context.Background(), authority.FactsQuery{Target: authority.TargetRef{GUID: "g", NC: "nc-1"}})
	}}
	r, _ := newRunner(t, b, nil, pinsFacts{&got}, sink{})
	rq := req()
	rq.Pins = pins
	if _, err := r.RunStore(context.Background(), rq); err != nil {
		t.Fatal(err)
	}
	if planErr != nil {
		t.Fatal(planErr)
	}
	if len(got) < 2 { // gate read plus Plan's read
		t.Fatalf("expected Plan's read to reach the port, got %d reads", len(got))
	}
	if last := got[len(got)-1]; len(last) != 0 {
		t.Fatalf("a Store plan read carried pins %v", last)
	}
	if pins["nc-1"] != "dc1.example" {
		t.Fatal("the request pins were modified")
	}
}

func TestPinnedReaderRefusesUnpinnedADTargetBeforeThePort(t *testing.T) {
	var got []authority.Pins
	pr := Pinned{port: pinsFacts{&got}, kind: kindAD, pins: authority.Pins{"nc-1": "dc1.example"}}
	for name, nc := range map[string]authority.NamingContextID{"empty NC": "", "unpinned NC": "nc-2"} {
		_, err := pr.Facts(context.Background(), authority.FactsQuery{Target: authority.TargetRef{GUID: "g", NC: nc}})
		if !errors.Is(err, ErrNoPin) {
			t.Errorf("%s: err = %v, want ErrNoPin", name, err)
		}
	}
	if len(got) != 0 {
		t.Fatalf("port called %d times for refused targets", len(got))
	}
	if _, err := pr.Facts(context.Background(), authority.FactsQuery{Target: authority.TargetRef{GUID: "g", NC: "nc-1"}}); err != nil || len(got) != 1 {
		t.Fatalf("pinned target: err=%v reads=%d", err, len(got))
	}
}

// dirStub is a directory-target Action that records whether Plan was ever reached.
type dirStub struct {
	target  TargetKind
	planned *int
}

func (d dirStub) Describe() Descriptor {
	return Descriptor{ID: "dir.thing.set", Version: 1, Permission: "dir.thing.set", ScopeClass: authz.ScopeTenant, Input: "#/components/schemas/Thing",
		Target: d.target, Reversibility: Reversible, AuditKind: "dir.thing.changed"}
}
func (d dirStub) Plan(context.Context, PlanContext, Input) ([]StepPlan, error) {
	*d.planned++
	return nil, nil
}
func (dirStub) Addressed(context.Context, Input, InventoryReader, int, int) ([]Addressed, error) {
	return []Addressed{{Refs: []AddressedRef{{Ref: authority.TargetRef{Connection: "c1", GUID: "22222222-2222-4222-8222-222222222222"}}}}}, nil
}
func (dirStub) Apply(context.Context, step.Step, StepPlan) (Outcome, error) { return Outcome{}, nil }
func (dirStub) Verify(context.Context, step.Step, StepPlan, Outcome) (Verdict, error) {
	return Verdict{}, nil
}
func (dirStub) Inverse(StepPlan, Outcome) (Input, error) { return nil, ErrIrreversible }
func (dirStub) Observe(context.Context, authority.Pins, StepPlan, time.Time) (Observation, error) {
	return "", nil
}

func TestDirectoryActionWithNoFactsPortIsRefusedBeforePlan(t *testing.T) {
	for _, target := range []TargetKind{TargetAD, TargetEntra} {
		planned := 0
		reg, err := NewRegistry(dirStub{target: target, planned: &planned})
		if err != nil {
			t.Fatal(err)
		}
		r, err := NewRunner(Config{SecretAttr: testSecretAttr, DB: &fakeDB{}, Audit: sink{}, Authz: &authzFake{}, Registry: reg})
		if err != nil {
			t.Fatal(err)
		}
		rq := req()
		rq.Action = "dir.thing.set"
		if _, err := r.SubmitDirectory(context.Background(), rq); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want ErrInvalid", target, err)
		}
		if planned != 0 {
			t.Errorf("%s: Plan ran %d times, want 0", target, planned)
		}
	}
}

func TestPinnedReaderNilPortFailsClosedForDirectoryTargetsOnly(t *testing.T) {
	q := authority.FactsQuery{Target: authority.TargetRef{GUID: "g", NC: "nc-1"}}
	for _, pr := range []Pinned{
		{kind: kindAD, pins: authority.Pins{"nc-1": "dc1"}},
		{kind: kindOther, pins: authority.Pins{"nc-1": "dc1"}}, // Entra
	} {
		if f, err := pr.Facts(context.Background(), q); !errors.Is(err, ErrInvalid) || f.Tier0 || f.Exists {
			t.Errorf("directory reader: facts=%+v err=%v, want ErrInvalid", f, err)
		}
	}
	if _, err := (Pinned{kind: kindStore}).Facts(context.Background(), q); err != nil {
		t.Errorf("store reader with nil port: %v, want unchanged (no error)", err)
	}
}

// Compile-time guard (T-0338): PlanContext.Facts takes PinnedFacts, which Pinned satisfies and
// the raw LiveFacts port must not, so no code path can plan against unpinned reads.
var _ PinnedFacts = Pinned{}

func TestLiveFactsIsNotPinnedFacts(t *testing.T) {
	var lf any = LiveFacts(pinsFacts{})
	if _, ok := lf.(PinnedFacts); ok {
		t.Fatal("LiveFacts port satisfies PinnedFacts: Plan could read without the operation's pins")
	}
}

// ctxFacts is a LiveFacts that, like client.ConnectorReads, fails without the tenant and a DSA pin
// for the target's naming context in the context (T-0466).
type ctxFacts struct{}

func (ctxFacts) Facts(ctx context.Context, _ authority.Pins, q authority.FactsQuery) (authority.Facts, error) {
	if _, ok := authority.TenantFrom(ctx); !ok {
		return authority.Facts{}, errors.New("read: no tenant in context")
	}
	if authority.DSAPinsFrom(ctx)[q.Target.NC] == "" {
		return authority.Facts{}, errors.New("read: no DSA pin for the naming context")
	}
	return authority.Facts{Exists: true}, nil
}

func TestAuthoriseTargetAppliesTenantAndDSAPins(t *testing.T) {
	r, _ := newRunner(t, behaviour{verifyOK: true}, nil, ctxFacts{}, sink{})
	chain := authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}
	tr := authority.TargetRef{GUID: "g1", NC: "nc-1"}
	pins := authority.Pins{"nc-1": "dc1.example"}
	tn := tenant.New()
	pin := Pinned{port: ctxFacts{}, kind: kindAD, pins: pins, dsas: authority.DSAPins{"nc-1": "guid"}, tenant: tn}
	if got := r.authoriseTarget(context.Background(), tn, chain, "p", tr, pin); got != "" {
		t.Fatalf("pinned read blocked: %q", got)
	}
	noDSA := Pinned{port: ctxFacts{}, kind: kindAD, pins: pins, tenant: tn}
	if got := r.authoriseTarget(context.Background(), tn, chain, "p", tr, noDSA); got != "facts_unavailable" {
		t.Fatalf("unpinned read: %q, want facts_unavailable (the fake must really require the pins)", got)
	}
}

func TestPlanReaderCarriesTenantAndDSAPins(t *testing.T) {
	pr := Pinned{port: ctxFacts{}, kind: kindAD, pins: authority.Pins{"nc-1": "dc1"}, dsas: authority.DSAPins{"nc-1": "guid"}, tenant: tenant.New()}
	if _, err := pr.Facts(context.Background(), authority.FactsQuery{Target: authority.TargetRef{NC: "nc-1"}}); err != nil {
		t.Fatal(err)
	}
}

// A Descriptor.TargetClass binds every planned step: an Action declaring "group" cannot plan a step
// aimed at the member (TM-D18).
func TestCheckPlanEnforcesTargetClass(t *testing.T) {
	u := &run{r: &Runner{cfg: Config{SecretAttr: testSecretAttr}}, d: Descriptor{ID: "x.group.add", Reversibility: Reversible, TargetClass: "group"}}
	step := func(class string) []StepPlan {
		return []StepPlan{{Kind: "k", Reversibility: Reversible, Target: authority.TargetRef{Class: class}}}
	}
	if err := u.checkPlan(step("user")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("member-targeted step: %v", err)
	}
	if err := u.checkPlan(step("group")); err != nil {
		t.Fatalf("group step: %v", err)
	}
}

// A KindOnly step plans no attributes: the marker must not hide a step that has a diff.
func TestCheckPlanRefusesKindOnlyWithDiff(t *testing.T) {
	u := &run{r: &Runner{cfg: Config{SecretAttr: testSecretAttr}}, d: Descriptor{ID: "x.user.set", Reversibility: Reversible}}
	step := StepPlan{Kind: "k", Reversibility: Reversible, KindOnly: true}
	if err := u.checkPlan([]StepPlan{step}); err != nil {
		t.Fatalf("KindOnly step with no diff: %v", err)
	}
	step.Diff = []Change{{Attribute: "mail", After: []string{"a@b.test"}}}
	if err := u.checkPlan([]StepPlan{step}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("KindOnly step with a diff: %v", err)
	}
}

// A known secret attribute planned without Secret is refused, not silently redacted (AG-9, DM-80.I4):
// the Action author must find out, and no value may reach the plan hash, a diff or an event (T-1287).
func TestCheckPlanRefusesStaticSecretAttributeWithoutSecretFlag(t *testing.T) {
	u := &run{r: &Runner{cfg: Config{SecretAttr: testSecretAttr}}, d: Descriptor{ID: "x.user.set", Reversibility: Reversible}}
	plan := func(attr string, flagged bool) []StepPlan {
		return []StepPlan{{Kind: "k", Reversibility: Reversible,
			Diff: []Change{{Attribute: attr, Secret: flagged, Before: []string{"old-value"}, After: []string{"P@ssw0rd!"}}}}}
	}
	for _, name := range testSecretNames {
		for _, spelled := range []string{name, strings.ToLower(name), strings.ToUpper(name)} {
			err := u.checkPlan(plan(spelled, false))
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), spelled) {
				t.Errorf("%s without Secret: err = %v, want ErrInvalid naming the attribute", spelled, err)
			} else if strings.Contains(err.Error(), "P@ssw0rd!") || strings.Contains(err.Error(), "old-value") {
				t.Errorf("%s: the error carries a value: %v", spelled, err)
			}
			steps := plan(spelled, true)
			if err := u.checkPlan(steps); err != nil {
				t.Errorf("%s with Secret: %v", spelled, err)
			} else if c := steps[0].Diff[0]; c.Before != nil || c.After != nil {
				t.Errorf("%s with Secret kept its values in the plan: %+v", spelled, c)
			}
		}
	}
	if err := u.checkPlan(plan("mail", false)); err != nil {
		t.Errorf("an ordinary attribute was refused: %v", err)
	}
}

// End to end: the run fails, nothing is written and no event carries the value.
func TestRunRefusesUnflaggedSecretAttribute(t *testing.T) {
	bad := func() []TypedStep[payload] {
		return []TypedStep[payload]{{
			Plan: StepPlan{Target: authority.TargetRef{GUID: "row-1", Class: "thing"}, Kind: "set", Reversibility: Reversible,
				Diff: []Change{{Attribute: "UnicodePwd", Before: []string{"old"}, After: []string{"P@ssw0rd!"}}}},
			Payload: payload{Row: "row-1"},
		}}
	}
	r, db := newRunner(t, behaviour{verifyOK: true, plan: bad}, nil, factsFake{}, sink{})
	_, err := r.RunStore(context.Background(), req())
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "UnicodePwd") {
		t.Fatalf("err = %v, want ErrInvalid naming UnicodePwd", err)
	}
	if len(db.writes) != 0 {
		t.Fatalf("writes = %v", db.writes)
	}
	for _, ev := range db.committed {
		for _, c := range ev.Changes {
			if len(c.Before) != 0 || len(c.After) != 0 {
				t.Fatalf("event carries values: %+v", c)
			}
		}
		if strings.Contains(fmt.Sprintf("%+v", ev), "P@ssw0rd!") {
			t.Fatalf("event carries the value: %+v", ev)
		}
	}
}

// An alias of a secret attribute must not slip past the name list: the directory accepts the OID, an
// ";option" suffix and padded names for the same attribute, so every non-plain name is refused, flagged
// Secret or not, and the error never carries a value (T-1287, security review).
func TestCheckPlanRefusesNonPlainAttributeNames(t *testing.T) {
	u := &run{r: &Runner{cfg: Config{SecretAttr: testSecretAttr}}, d: Descriptor{ID: "x.user.set", Reversibility: Reversible}}
	for _, name := range []string{
		"1.2.840.113556.1.4.90", "unicodePwd;binary", " unicodePwd", "unicodePwd ",
		"OID.1.2.840.113556.1.4.90", "unicodePwd\x00", "", "9mail", "a.b",
	} {
		for _, flagged := range []bool{false, true} {
			steps := []StepPlan{{Kind: "k", Reversibility: Reversible,
				Diff: []Change{{Attribute: name, Secret: flagged, Before: []string{"old-value"}, After: []string{"P@ssw0rd!"}}}}}
			err := u.checkPlan(steps)
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), fmt.Sprintf("%q", name)) {
				t.Errorf("%q (Secret=%v): err = %v, want ErrInvalid naming the attribute", name, flagged, err)
			} else if strings.Contains(err.Error(), "P@ssw0rd!") || strings.Contains(err.Error(), "old-value") {
				t.Errorf("%q: the error carries a value: %v", name, err)
			}
		}
	}
	for _, name := range []string{"mail", "msDS-ManagedPassword", "outcome_reason", "unicodePwd"} {
		steps := []StepPlan{{Kind: "k", Reversibility: Reversible, Diff: []Change{{Attribute: name, Secret: true}}}}
		if err := u.checkPlan(steps); err != nil {
			t.Errorf("plain name %q refused: %v", name, err)
		}
	}
}

// End to end, the OID spelling of unicodePwd: the run fails before anything is persisted or written.
func TestRunRefusesSecretAttributeByOID(t *testing.T) {
	bad := func() []TypedStep[payload] {
		return []TypedStep[payload]{{
			Plan: StepPlan{Target: authority.TargetRef{GUID: "row-1", Class: "thing"}, Kind: "set", Reversibility: Reversible,
				Diff: []Change{{Attribute: "1.2.840.113556.1.4.90", Before: []string{"old"}, After: []string{"P@ssw0rd!"}}}},
			Payload: payload{Row: "row-1"},
		}}
	}
	r, db := newRunner(t, behaviour{verifyOK: true, plan: bad}, nil, factsFake{}, sink{})
	_, err := r.RunStore(context.Background(), req())
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "1.2.840.113556.1.4.90") {
		t.Fatalf("err = %v, want ErrInvalid naming the attribute", err)
	}
	if len(db.writes) != 0 {
		t.Fatalf("writes = %v", db.writes)
	}
	if s := fmt.Sprintf("%+v %+v", db.committed, db.writes); strings.Contains(s, "P@ssw0rd!") {
		t.Fatalf("a persisted record or event carries the value: %s", s)
	}
}

// A runner without the secret-attribute predicate would let a password into the plan and the audit
// trail, so it is not built (AG-9).
func TestNewRunnerRequiresSecretAttr(t *testing.T) {
	reg, _ := NewRegistry()
	_, err := NewRunner(Config{DB: &fakeDB{}, Audit: sink{}, Authz: &authzFake{}, Registry: reg})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "SecretAttr") {
		t.Fatalf("NewRunner without SecretAttr: %v", err)
	}
}
