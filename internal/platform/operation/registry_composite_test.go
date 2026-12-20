package operation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// descOnly is an Action that is only its Descriptor; NewRegistry reads nothing else.
type descOnly struct {
	Action
	d Descriptor
}

func (a descOnly) Describe() Descriptor { return a.d }

// observed adds Observer, which a member directory Action must implement.
type observed struct{ descOnly }

func (observed) Addressed(context.Context, Input, InventoryReader, int, int) ([]Addressed, error) {
	return nil, nil
}

func (observed) Observe(context.Context, authority.Pins, StepPlan, time.Time) (Observation, error) {
	return ObservedBefore, nil
}

func memberDesc(id ActionID) Descriptor {
	return Descriptor{ID: id, Version: 1, Permission: authz.Permission("test.composite.member"), ScopeClass: authz.ScopeTenant,
		Input: "Test", Target: TargetAD, AuditKind: "test.composite.member", Reversibility: Reversible, Composable: true}
}

func compositeDesc(members ...ActionID) Descriptor {
	return Descriptor{ID: "test.composite.run", Version: 1, Permission: authz.Permission("test.composite.run"), ScopeClass: authz.ScopeTenant,
		Input: "Test", Target: TargetComposite, AuditKind: "test.composite.run", Reversibility: Reversible,
		Members: members, MaxItemsPerSubject: 4}
}

func TestNewRegistryComposite(t *testing.T) {
	const a, b = ActionID("test.member.a"), ActionID("test.member.b")
	cases := []struct {
		name string
		edit func(c, m1, m2 *Descriptor)
		want string // "" means accepted
	}{
		{"accepted", func(_, _, _ *Descriptor) {}, ""},
		{"accepted: worst class, secret, bounds, member declarations", func(c, m1, m2 *Descriptor) {
			m2.Reversibility, c.Reversibility = Irreversible, Irreversible
			m1.SecretInput, c.SecretInput = true, true
			c.MaxItemsPerSubject = 64
			m1.Creates, m1.SubjectAttr = true, "manager"
			m2.Target = TargetEntra
		}, ""},
		{"accepted: composite secret without a secret member", func(c, _, _ *Descriptor) { c.SecretInput = true }, ""},
		{"unregistered member", func(c, _, _ *Descriptor) { c.Members = []ActionID{a, "test.member.gone"} }, "not registered"},
		{"member not composable", func(_, m1, _ *Descriptor) { m1.Composable = false }, "not Composable"},
		{"member is a composite", func(c, _, _ *Descriptor) { c.Members = []ActionID{a, c.ID} }, "not Composable"},
		{"composite declared composable", func(c, _, _ *Descriptor) { c.Composable = true }, "Composable"},
		{"store member", func(_, m1, _ *Descriptor) { m1.Target = TargetStore }, "Composable"},
		{"control-plane member", func(_, m1, _ *Descriptor) { m1.ControlPlane = true }, "authority"},
		{"platform-audit member", func(_, m1, _ *Descriptor) { m1.PlatformAudit, m1.StepUp = true, true }, "must target the store"},
		{"consent member", func(_, m1, _ *Descriptor) {
			m1.RequiresTenantConsent, m1.PlatformAudit, m1.StepUp = true, true, true
		}, "must target the store"},
		{"platform-scope member", func(_, m1, _ *Descriptor) {
			m1.ScopeClass, m1.StepUp, m1.Permission = authz.ScopePlatform, true, "test.composite.platform"
		}, "authority"},
		{"control-plane composite", func(c, _, _ *Descriptor) { c.ControlPlane = true }, "authority"},
		{"class below the worst member", func(_, _, m2 *Descriptor) { m2.Reversibility = Lossy }, "Reversibility"},
		{"class above the worst member", func(c, _, _ *Descriptor) { c.Reversibility = Lossy }, "Reversibility"},
		{"secret member, plain composite", func(_, m1, _ *Descriptor) { m1.SecretInput = true }, "SecretInput"},
		{"no stride", func(c, _, _ *Descriptor) { c.MaxItemsPerSubject = 0 }, "MaxItemsPerSubject"},
		{"stride above 64", func(c, _, _ *Descriptor) { c.MaxItemsPerSubject = 65 }, "MaxItemsPerSubject"},
		{"composite without members", func(c, _, _ *Descriptor) { c.Members = nil }, "Members"},
		{"member listed twice", func(c, _, _ *Descriptor) { c.Members = []ActionID{a, a, b} }, "twice"},
		{"members on a plain action", func(_, m1, _ *Descriptor) { m1.Members = []ActionID{b} }, "composite"},
		{"stride on a plain action", func(_, m1, _ *Descriptor) { m1.MaxItemsPerSubject = 1 }, "composite"},
		{"composite creates", func(c, _, _ *Descriptor) { c.Creates = true }, "composite"},
		{"composite subject attribute", func(c, _, _ *Descriptor) { c.SubjectAttr = "manager" }, "composite"},
		{"subject attribute not a name", func(_, m1, _ *Descriptor) { m1.SubjectAttr = "a)(b" }, "SubjectAttr"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, m1, m2 := compositeDesc(a, b), memberDesc(a), memberDesc(b)
			tc.edit(&c, &m1, &m2)
			// The composite is registered first: members resolve after every Action is read.
			// It has no Observer: it has no step of its own to read back.
			comp := DefineComposite(c, func(context.Context, PlanContext, struct{}) error { return nil })
			_, err := NewRegistry(comp, observed{descOnly{d: m1}}, observed{descOnly{d: m2}})
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("NewRegistry: %v", err)
			case tc.want != "" && (!errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("NewRegistry error = %v, want ErrInvalid mentioning %q", err, tc.want)
			}
		})
	}
}

// NewRegistry refuses a platform Action on a directory target before it looks at composition (the cases
// above). The composite rule reserves the platform authorities on its own as well.
func TestCompositeReservesPlatformAuthority(t *testing.T) {
	for name, edit := range map[string]func(*Descriptor){
		"platform audit": func(d *Descriptor) { d.PlatformAudit = true },
		"tenant consent": func(d *Descriptor) { d.RequiresTenantConsent = true },
	} {
		for kind, d := range map[string]Descriptor{"member": memberDesc("test.member.a"), "composite": compositeDesc("test.member.a")} {
			edit(&d)
			if err := d.validateComposite(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "authority") {
				t.Errorf("%s %s: validateComposite = %v, want ErrInvalid mentioning authority", name, kind, err)
			}
		}
	}
}

// The composite fields are omitted for a single Action, so its hashed bytes do not change; every one
// of them, and the plan's step-up flag, is part of the hash when set.
func TestPlanHashOfCompositeFields(t *testing.T) {
	d := compositeDesc("test.member.a")
	sub, err := step.SubjectOfObject("11111111-1111-4111-8111-111111111111", "33333333-3333-4333-8333-333333333333")
	if err != nil {
		t.Fatal(err)
	}
	base := StepPlan{Kind: "modify", Reversibility: Reversible}
	hash := func(sp StepPlan, stepUp bool) string {
		t.Helper()
		h, err := PlanHashOf(d, []StepPlan{sp}, stepUp)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	seen := map[string]string{hash(base, false): "base"}
	for name, h := range map[string]string{
		"step up":      hash(base, true),
		"member":       hash(with(base, func(sp *StepPlan) { sp.Member = "test.member.a" }), false),
		"member ver":   hash(with(base, func(sp *StepPlan) { sp.MemberVersion = 2 }), false),
		"subject":      hash(with(base, func(sp *StepPlan) { sp.Subject = sub }), false),
		"from subject": hash(with(base, func(sp *StepPlan) { sp.FromSubject = step.UseTarget() }), false),
	} {
		if other, dup := seen[h]; dup {
			t.Errorf("%s hashes like %s", name, other)
		}
		seen[h] = name
	}
}

func with(sp StepPlan, edit func(*StepPlan)) StepPlan { edit(&sp); return sp }
