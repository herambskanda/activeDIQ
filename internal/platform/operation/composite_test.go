package operation

import (
	"context"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// PlanContext.Member hands a composite a count, never a step (O7, B1): this does not compile otherwise.
var _ func(PlanContext, context.Context, ActionID, step.Subject, Input) (int, error) = PlanContext.Member

// planned is a member whose Plan is the given function.
type planned struct {
	observed
	plan func(context.Context, PlanContext, Input) ([]StepPlan, error)
}

func (p planned) Plan(ctx context.Context, pc PlanContext, in Input) ([]StepPlan, error) {
	return p.plan(ctx, pc, in)
}

func member(id ActionID, plan func(context.Context, PlanContext, Input) ([]StepPlan, error)) planned {
	return planned{observed: observed{descOnly{d: memberDesc(id)}}, plan: plan}
}

func oneStep(context.Context, PlanContext, Input) ([]StepPlan, error) {
	return []StepPlan{{Kind: "modify", Reversibility: Reversible}}, nil
}

const memberID = ActionID("test.member.a")

type none struct{}

// boundComposite registers a composite over m and returns it as the registry holds it.
func boundComposite(t *testing.T, m Action, plan func(context.Context, PlanContext, none) error) Action {
	t.Helper()
	reg, err := NewRegistry(DefineComposite(compositeDesc(memberID), plan), m)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := reg.Lookup("test.composite.run")
	return a
}

func planOf(t *testing.T, m Action, plan func(context.Context, PlanContext, none) error) ([]StepPlan, error) {
	t.Helper()
	return boundComposite(t, m, plan).Plan(context.Background(), PlanContext{}, Input(`{}`))
}

func calls(id ActionID) func(context.Context, PlanContext, none) error {
	return func(ctx context.Context, pc PlanContext, _ none) error {
		_, err := pc.Member(ctx, id, step.Subject{}, Input(`{}`))
		return err
	}
}

func TestMemberRefusesNonMember(t *testing.T) {
	for _, id := range []ActionID{"test.member.other", "test.composite.run", ""} {
		_, err := planOf(t, member(memberID, oneStep), calls(id))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "not a member") {
			t.Errorf("Member(%q) = %v, want ErrInvalid naming a non-member", id, err)
		}
	}
	if _, err := (PlanContext{}).Member(context.Background(), memberID, step.Subject{}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("Member outside a composite's Plan = %v, want ErrInvalid", err)
	}
}

func TestCompositePlanWithoutMembersInvalid(t *testing.T) {
	noSteps := func(context.Context, PlanContext, Input) ([]StepPlan, error) { return nil, nil }
	for name, got := range map[string]func() error{
		"no Member call": func() error {
			_, err := planOf(t, member(memberID, oneStep), func(context.Context, PlanContext, none) error { return nil })
			return err
		},
		"members plan nothing": func() error { _, err := planOf(t, member(memberID, noSteps), calls(memberID)); return err },
		"not registered": func() error {
			c := DefineComposite(compositeDesc(memberID), calls(memberID))
			_, err := c.Plan(context.Background(), PlanContext{}, Input(`{}`))
			return err
		},
		"unknown input member": func() error {
			c := boundComposite(t, member(memberID, oneStep), calls(memberID))
			_, err := c.Plan(context.Background(), PlanContext{}, Input(`{"x":1}`))
			return err
		},
	} {
		if err := got(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
	}
}

func TestMemberFailureFailsTheCompositePlan(t *testing.T) {
	refused := &PlanRefusal{Code: "owner_only"}
	ran := 0
	m := member(memberID, func(context.Context, PlanContext, Input) ([]StepPlan, error) {
		ran++
		if ran == 1 {
			return nil, refused
		}
		return oneStep(context.Background(), PlanContext{}, nil)
	})
	// The composite drops the refusal and goes on: it gets no partial plan.
	steps, err := planOf(t, m, func(ctx context.Context, pc PlanContext, _ none) error {
		_, _ = pc.Member(ctx, memberID, step.Subject{}, nil)
		_, again := pc.Member(ctx, memberID, step.Subject{}, nil)
		if !errors.Is(again, error(refused)) {
			t.Errorf("second call = %v, want the first refusal", again)
		}
		return nil
	})
	var pr *PlanRefusal
	if !errors.As(err, &pr) || pr != refused || steps != nil || ran != 1 {
		t.Fatalf("steps %v, err %v, member ran %d times: want the refusal alone", steps, err, ran)
	}
}

func TestMemberAfterPlanReturnedRefused(t *testing.T) {
	var kept PlanContext
	if _, err := planOf(t, member(memberID, oneStep), func(ctx context.Context, pc PlanContext, n none) error {
		kept = pc
		return calls(memberID)(ctx, pc, n)
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := kept.Member(context.Background(), memberID, step.Subject{}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Member after Plan = %v, want ErrInvalid", err)
	}
}

func TestMemberStepClassCaps(t *testing.T) {
	cases := map[string]struct {
		d    func(*Descriptor)
		sp   StepPlan
		want bool // refused
	}{
		"within":       {func(*Descriptor) {}, StepPlan{Reversibility: Reversible}, false},
		"above":        {func(*Descriptor) {}, StepPlan{Reversibility: Lossy}, true},
		"no class":     {func(*Descriptor) {}, StepPlan{}, true},
		"right target": {func(d *Descriptor) { d.TargetClass = "group" }, StepPlan{Reversibility: Reversible, Target: authority.TargetRef{Class: "group"}}, false},
		"wrong target": {func(d *Descriptor) { d.TargetClass = "group" }, StepPlan{Reversibility: Reversible, Target: authority.TargetRef{Class: "user"}}, true},
	}
	for name, tc := range cases {
		m := member(memberID, func(context.Context, PlanContext, Input) ([]StepPlan, error) { return []StepPlan{tc.sp}, nil })
		tc.d(&m.d)
		_, err := planOf(t, m, calls(memberID))
		if got := errors.Is(err, ErrInvalid); got != tc.want || !tc.want && err != nil {
			t.Errorf("%s: err = %v, want refused %t", name, err, tc.want)
		}
	}
}

// A composite cannot reach a member's step, or what the member reads, through anything it holds (B1).
func TestCompositeCannotRewriteMemberStep(t *testing.T) {
	var seenPC PlanContext
	var seenCtx context.Context
	shared := []string{"cn=allowed"}
	sub, err := step.SubjectOfObject("11111111-1111-4111-8111-111111111111", "33333333-3333-4333-8333-333333333333")
	if err != nil {
		t.Fatal(err)
	}
	m := member(memberID, func(ctx context.Context, pc PlanContext, _ Input) ([]StepPlan, error) {
		seenCtx, seenPC = ctx, pc
		return []StepPlan{{Kind: "modify", Reversibility: Reversible, Diff: []Change{{Attribute: "member", After: shared}},
			Member: "test.member.forged", MemberVersion: 9}}, nil
	})
	type key struct{}
	kernel := context.WithValue(context.Background(), key{}, "kernel")
	tn := tenant.New()
	in := PlanContext{Pins: authority.Pins{"nc": "dc1"}, Tenant: tn,
		Actor: authority.Chain{Requester: authority.Principal{ID: "alice"}, Via: []authority.Principal{{ID: "token"}}}}
	c := boundComposite(t, m, func(_ context.Context, pc PlanContext, _ none) error {
		pc.Pins["nc"], pc.Actor.Via[0].ID, pc.Tenant = "evil", "forged", tenant.New()
		pc.Facts, pc.Tx = nil, nil
		if _, err := pc.Member(context.Background(), memberID, sub, nil); err != nil {
			return err
		}
		shared[0] = "cn=domain admins" // what the composite still holds is not what was accumulated
		return nil
	})
	steps, err := c.Plan(kernel, in, Input(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := steps[0].Diff[0].After[0]; got != "cn=allowed" {
		t.Errorf("accumulated step aliases the composite's memory: %q", got)
	}
	if steps[0].Member != memberID || steps[0].MemberVersion != 1 || steps[0].Subject != sub {
		t.Errorf("stamp = %q v%d %q", steps[0].Member, steps[0].MemberVersion, steps[0].Subject)
	}
	if seenCtx.Value(key{}) != "kernel" || seenPC.Pins["nc"] != "dc1" || seenPC.Tenant != tn || seenPC.Actor.Via[0].ID != "token" {
		t.Errorf("member planned with what the composite passed: pins %v tenant %v actor %v", seenPC.Pins, seenPC.Tenant, seenPC.Actor)
	}
	if in.Pins["nc"] != "dc1" || in.Actor.Via[0].ID != "token" {
		t.Errorf("the composite wrote through to the kernel's PlanContext: %v %v", in.Pins, in.Actor)
	}
}

// The composite's own reader requires no pin (it has no target kind of its own); an AD member's does.
func TestADMemberReadsOnlyPinnedNC(t *testing.T) {
	var readErr error
	m := member(memberID, func(ctx context.Context, pc PlanContext, _ Input) ([]StepPlan, error) {
		_, readErr = pc.Facts.Facts(ctx, authority.FactsQuery{Target: authority.TargetRef{NC: "nc-unpinned"}})
		return oneStep(ctx, pc, nil)
	})
	c := boundComposite(t, m, calls(memberID))
	if _, err := c.Plan(context.Background(), PlanContext{Facts: (&Runner{cfg: Config{Facts: ctxFacts{}}}).pinnedOf(compositeDesc(memberID), tenant.New(), nil, nil, false)}, Input(`{}`)); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(readErr, ErrNoPin) {
		t.Fatalf("unpinned read by an AD member = %v, want refused", readErr)
	}
}

// Every reference a StepPlan holds is copied: a field added later without a copy fails here.
func TestCloneStepCopiesEveryReference(t *testing.T) {
	var fill func(v reflect.Value)
	fill = func(v reflect.Value) {
		switch v.Kind() {
		case reflect.Slice:
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			fill(v.Index(0))
		case reflect.Struct:
			for i := range v.NumField() {
				if v.Field(i).CanSet() {
					fill(v.Field(i))
				}
			}
		case reflect.String:
			v.SetString("x")
		case reflect.Int:
			v.SetInt(1)
		case reflect.Uint8:
			v.SetUint(1)
		case reflect.Bool:
			v.SetBool(true)
		default:
			t.Fatalf("cloneStep: StepPlan has a %s; teach cloneStep and this test about it", v.Kind())
		}
	}
	var sp StepPlan
	fill(reflect.ValueOf(&sp).Elem())
	cp := cloneStep(sp)
	if !reflect.DeepEqual(sp, cp) {
		t.Fatalf("clone differs: %+v != %+v", cp, sp)
	}
	var shared func(path string, a, b reflect.Value)
	shared = func(path string, a, b reflect.Value) {
		switch a.Kind() {
		case reflect.Slice:
			if a.Pointer() == b.Pointer() {
				t.Errorf("%s is shared with the original", path)
			}
			shared(path+"[0]", a.Index(0), b.Index(0))
		case reflect.Struct:
			for i := range a.NumField() {
				if a.Type().Field(i).IsExported() {
					shared(path+"."+a.Type().Field(i).Name, a.Field(i), b.Field(i))
				}
			}
		}
	}
	shared("StepPlan", reflect.ValueOf(sp), reflect.ValueOf(cp))
}

// wrapped embeds a composite as an Action: it is not the kernel's composite.
type wrapped struct{ Action }

func TestRegistryRefusesNonKernelComposite(t *testing.T) {
	d := compositeDesc(memberID)
	for name, c := range map[string]Action{
		"hand written":    descOnly{d: d},
		"wrapped":         wrapped{DefineComposite(d, calls(memberID))},
		"no plan":         DefineComposite[none](d, nil),
		"chunked, no sum": DefineChunkedComposite[none](d, nil, func(context.Context, PlanContext, none, int, int) error { return nil }),
	} {
		_, err := NewRegistry(c, member(memberID, oneStep))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "DefineComposite") {
			t.Errorf("%s: NewRegistry = %v, want ErrInvalid", name, err)
		}
	}
}

func TestMembersAreFixedAtDefine(t *testing.T) {
	members := []ActionID{memberID}
	d := compositeDesc(members...)
	d.Members = members
	c := DefineComposite(d, calls(memberID))
	members[0] = "test.member.other"
	c.Describe().Members[0] = "test.member.other"
	if got := c.Describe().Members; !slices.Equal(got, []ActionID{memberID}) {
		t.Fatalf("Members changed after DefineComposite: %v", got)
	}
}

func TestStorePathsRefuseComposite(t *testing.T) {
	c := DefineComposite(compositeDesc(memberID), calls(memberID))
	reg, err := NewRegistry(c, member(memberID, oneStep))
	if err != nil {
		t.Fatal(err)
	}
	db := &fakeDB{}
	r, err := NewRunner(Config{SecretAttr: testSecretAttr, DB: db, Audit: sink{}, Authz: &authzFake{}, Registry: reg})
	if err != nil {
		t.Fatal(err)
	}
	request := Request{Tenant: tenant.New(), Operation: "0b6c1d1e-0000-4000-8000-000000000001", Action: "test.composite.run",
		Input: Input(`{}`), Actor: authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}}
	ctx := context.Background()
	for name, call := range map[string]func() error{
		"RunStore":     func() error { _, err := r.RunStore(ctx, request); return err },
		"SubmitStore":  func() error { _, err := r.SubmitStore(ctx, request); return err },
		"PreviewStore": func() error { _, err := r.PreviewStore(ctx, request); return err },
	} {
		if err := call(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "composite") {
			t.Errorf("%s = %v, want ErrInvalid naming the composite", name, err)
		}
	}
	a, _ := reg.Lookup("test.composite.run")
	var zero step.Step // the refusals read nothing from it; only operation/step constructs one (O1)
	_, applyErr := a.Apply(ctx, zero, StepPlan{})
	_, verifyErr := a.Verify(ctx, zero, StepPlan{}, Outcome{})
	_, inverseErr := a.Inverse(StepPlan{}, Outcome{})
	for name, err := range map[string]error{"Apply": applyErr, "Verify": verifyErr, "Inverse": inverseErr} {
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s = %v, want ErrInvalid", name, err)
		}
	}
}

func TestSubmitDirectoryRefusesComposite(t *testing.T) {
	reg, err := NewRegistry(DefineComposite(compositeDesc(memberID), calls(memberID)), member(memberID, oneStep))
	if err != nil {
		t.Fatal(err)
	}
	db := &fakeDB{}
	r, err := NewRunner(Config{SecretAttr: testSecretAttr, DB: db, Audit: sink{}, Authz: &authzFake{}, Registry: reg, Facts: factsFake{}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.SubmitDirectory(context.Background(), Request{Tenant: tenant.New(), Action: "test.composite.run", Input: Input(`{}`),
		Actor: authority.Chain{Requester: authority.Principal{ID: "alice", Kind: authority.Human}}})
	if !errors.Is(err, ErrTarget) || !strings.Contains(err.Error(), "composite") {
		t.Errorf("SubmitDirectory = %v, want ErrTarget naming the composite", err)
	}
	// No transaction at all, so no INSERT.
	if db.txs != 0 || len(db.writes) != 0 {
		t.Errorf("SubmitDirectory used the database: %d transactions, writes %v", db.txs, db.writes)
	}
}

func TestMemberCancelledContextFailsTheCompositePlan(t *testing.T) {
	steps, err := planOf(t, member(memberID, oneStep), func(ctx context.Context, pc PlanContext, _ none) error {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, _ = pc.Member(cancelled, memberID, step.Subject{}, Input(`{}`)) // dropped on purpose
		_, _ = pc.Member(ctx, memberID, step.Subject{}, Input(`{}`))
		return nil
	})
	if !errors.Is(err, context.Canceled) || steps != nil {
		t.Fatalf("Plan = %d steps, %v; want no steps and context.Canceled", len(steps), err)
	}
}

func TestMemberCannotWriteThroughItsInput(t *testing.T) {
	scribble := func(ctx context.Context, pc PlanContext, in Input) ([]StepPlan, error) {
		in[0] = 'X'
		return oneStep(ctx, pc, in)
	}
	buf := Input(`{}`)
	if _, err := planOf(t, member(memberID, scribble), func(ctx context.Context, pc PlanContext, _ none) error {
		_, err := pc.Member(ctx, memberID, step.Subject{}, buf)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if string(buf) != `{}` {
		t.Fatalf("the member wrote into the composite's input: %s", buf)
	}
}

func TestPlanChunkRefusesChunkBeyondCount(t *testing.T) {
	c := DefineChunkedComposite(compositeDesc(memberID), func(none) (int, error) { return 2, nil },
		func(ctx context.Context, pc PlanContext, _ none, _, n int) error {
			for range min(n, 3) { // bounded: an unrefused huge n must fail the test, not hang it
				if _, err := pc.Member(ctx, memberID, step.Subject{}, Input(`{}`)); err != nil {
					return err
				}
			}
			return nil
		})
	reg, err := NewRegistry(c, member(memberID, oneStep))
	if err != nil {
		t.Fatal(err)
	}
	a, _ := reg.Lookup("test.composite.run")
	cp := a.(ChunkPlanner)
	chunk := func(first, n int) error {
		_, err := cp.PlanChunk(context.Background(), PlanContext{}, Input(`{}`), first, n)
		return err
	}
	if err := chunk(1, 1); err != nil {
		t.Fatalf("PlanChunk(1, 1) of 2 = %v", err)
	}
	for _, r := range [][2]int{{0, 3}, {1, 2}, {2, 1}, {1, math.MaxInt}} {
		if err := chunk(r[0], r[1]); !errors.Is(err, ErrInvalid) {
			t.Errorf("PlanChunk(%d, %d) of 2 = %v, want ErrInvalid", r[0], r[1], err)
		}
	}
}
