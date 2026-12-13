package operationtest

import (
	"context"
	"encoding/json/v2"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// memberFixture is a fixtureAction that may be a composite member. Its two flags break one clause each.
type memberFixture struct {
	*fixtureAction
	drifts    bool // every Plan differs from the one before it
	overClass bool // plans a Lossy step while declaring Reversible
	plans     int
}

func (m *memberFixture) Describe() operation.Descriptor {
	d := m.fixtureAction.Describe()
	d.Composable = true
	return d
}

func (m *memberFixture) Observe(context.Context, authority.Pins, operation.StepPlan, time.Time) (operation.Observation, error) {
	return operation.ObservedBefore, nil
}

func (m *memberFixture) Plan(ctx context.Context, pc operation.PlanContext, in operation.Input) ([]operation.StepPlan, error) {
	steps, err := m.fixtureAction.Plan(ctx, pc, in)
	m.plans++
	for i := range steps {
		if m.drifts {
			steps[i].Preconditions = slices.Repeat([]string{"again"}, m.plans)
		}
		if m.overClass {
			steps[i].Reversibility = operation.Lossy
		}
	}
	return steps, err
}

type namesInput struct{ Names []string }

const (
	memberA = operation.ActionID("test.member.a")
	memberB = operation.ActionID("test.member.b")
)

func compositeDescriptor() operation.Descriptor {
	return operation.Descriptor{ID: "test.composite.run", Version: 1, Permission: "test.permission", ScopeClass: authz.ScopeTenant,
		Input: "#/components/schemas/Test", Target: operation.TargetComposite, AuditKind: "test.composite.run",
		Reversibility: operation.Reversible, Members: []operation.ActionID{memberA, memberB}, MaxItemsPerSubject: 2}
}

// planNames plans both members for each name: the Subject is the name's request key.
func planNames(ctx context.Context, pc operation.PlanContext, names []string) error {
	key := slices.Repeat([]byte{7}, 32)
	for _, name := range names {
		sub, err := step.SubjectOfKey(key, name)
		if err != nil {
			return err
		}
		in, err := json.Marshal(fixtureInput{Value: name})
		if err != nil {
			return err
		}
		for _, id := range []operation.ActionID{memberA, memberB} {
			if _, err := pc.Member(ctx, id, sub, in); err != nil {
				return err
			}
		}
	}
	return nil
}

func countNames(in namesInput) (int, error) { return len(in.Names), nil }

func chunkNames(ctx context.Context, pc operation.PlanContext, in namesInput, first, n int) error {
	return planNames(ctx, pc, in.Names[first:first+n])
}

func compositeFixture() (CompositeFixture, *memberFixture, *memberFixture) {
	mk := func(id operation.ActionID) (*memberFixture, CompositeMember) {
		a, fx := newFixture(id)
		fx.SecretAttr = func(string) bool { return false }
		m := &memberFixture{fixtureAction: a}
		return m, CompositeMember{Action: m, Fixture: fx}
	}
	a, am := mk(memberA)
	b, bm := mk(memberB)
	return CompositeFixture{Tenant: tenant.New(), Input: operation.Input(`{"Names":["ann","bob","cy"]}`), Members: []CompositeMember{am, bm}}, a, b
}

func TestCompositeContractPasses(t *testing.T) {
	for name, composite := range map[string]operation.Action{
		"inline": operation.DefineComposite(compositeDescriptor(), func(ctx context.Context, pc operation.PlanContext, in namesInput) error {
			return planNames(ctx, pc, in.Names)
		}),
		"chunked": operation.DefineChunkedComposite(compositeDescriptor(), countNames, chunkNames),
	} {
		t.Run(name, func(t *testing.T) {
			fx, _, _ := compositeFixture()
			CompositeContract(t, composite, fx)
			path, err := CoveragePath()
			if err != nil {
				t.Fatal(err)
			}
			records, err := ReadCoverage(path)
			if err != nil {
				t.Fatal(err)
			}
			ran := Ran(records)
			for _, id := range []operation.ActionID{"test.composite.run", memberA, memberB} {
				if !slices.Contains(ran, id) {
					t.Errorf("no coverage record for %q", id)
				}
			}
			last := records[len(records)-1]
			if !last.Passed || last.Steps != 6 {
				t.Errorf("composite record = %+v, want passed with 6 steps", last)
			}
		})
	}
}

func TestCompositeContractBites(t *testing.T) {
	inline := func() operation.Action {
		return operation.DefineComposite(compositeDescriptor(), func(ctx context.Context, pc operation.PlanContext, in namesInput) error {
			return planNames(ctx, pc, in.Names)
		})
	}
	cases := []struct {
		name      string
		composite operation.Action
		edit      func(fx *CompositeFixture, a, b *memberFixture)
		want      string
	}{
		{"member plan drifts", inline(), func(_ *CompositeFixture, a, _ *memberFixture) { a.drifts = true }, ClauseCompositeReplay},
		{"member exceeds its class", inline(), func(_ *CompositeFixture, a, _ *memberFixture) { a.overClass = true }, ClauseCompositeClassCap},
		{"member plan writes", inline(), func(_ *CompositeFixture, _, b *memberFixture) { b.planWritesSQL, b.planSwallows = true, true }, ClausePlanReadOnly},
		{"composite writes", operation.DefineComposite(compositeDescriptor(), func(ctx context.Context, pc operation.PlanContext, in namesInput) error {
			_, _ = pc.Tx.Exec(ctx, "DELETE FROM thing")
			return planNames(ctx, pc, in.Names)
		}), nil, ClausePlanReadOnly},
		{"member without a fixture", inline(), func(fx *CompositeFixture, _, _ *memberFixture) { fx.Members = fx.Members[:1] }, ClauseCompositeMember},
		{"member fails its own Contract", inline(), func(_ *CompositeFixture, a, _ *memberFixture) { a.verifyBlind = true }, ClauseCompositeMember},
		{"chunks differ from Plan", operation.DefineChunkedComposite(compositeDescriptor(), countNames,
			func(ctx context.Context, pc operation.PlanContext, in namesInput, first, n int) error {
				names := slices.Clone(in.Names[first : first+n])
				if n == 1 {
					names[0] += "-chunk"
				}
				return planNames(ctx, pc, names)
			}), nil, ClauseCompositeReplay},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx, a, b := compositeFixture()
			if tc.edit != nil {
				tc.edit(&fx, a, b)
			}
			if got := clauses(CheckComposite(t, tc.composite, fx)); !slices.Contains(got, tc.want) {
				t.Fatalf("clauses = %v, want %q", got, tc.want)
			}
		})
	}
}
