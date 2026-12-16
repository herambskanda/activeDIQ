package operationtest

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The composite clauses (ADR-0005 O7 as amended by M2c-F0). plan-read-only applies too.
//
//	composite-replay          the composite's steps differ from what each member's own Plan returns for
//	                          the same input (inline), or its PlanChunk slices, concatenated, differ
//	                          from its Plan (ChunkPlanner only);
//	composite-class-cap       a member planned a step beyond its own reversibility class;
//	composite-member-coverage a Member of the Descriptor has no fixture here, or fails Contract.
//
// That a composite cannot obtain a member step is a property of the type: PlanContext.Member returns a
// count only.
const (
	ClauseCompositeReplay   = "composite-replay"
	ClauseCompositeClassCap = "composite-class-cap"
	ClauseCompositeMember   = "composite-member-coverage"
)

// CompositeMember is one member of the composite under test, with the Fixture its own Contract takes.
type CompositeMember struct {
	Action  operation.Action
	Fixture Fixture
}

// CompositeFixture is what a composite needs to be exercised.
type CompositeFixture struct {
	// Input is a valid input of the composite. For a chunked composite it should name at least two
	// Subjects, so the chunked path is really split.
	Input operation.Input
	// Tenant is the tenant the plan runs under. The test supplies it (tenant.New()), so the kit mints none
	// (ADR-0002 rule 5).
	Tenant tenant.ID
	// Members holds one entry for every id in the composite's Descriptor.Members.
	Members []CompositeMember
	// Facts, Pins, Actor and Templates are the PlanContext the composite and its members plan with;
	// their zero values answer empty facts, "contract-human" and every Template allowed.
	Facts     operation.LiveFacts
	Pins      authority.Pins
	Actor     authority.Chain
	Templates operation.TemplateGate
	// Directory is the FakeDirectory the members were built with, or nil.
	Directory *FakeDirectory
}

// CompositeContract is Contract for a composite built with operation.DefineComposite or
// DefineChunkedComposite: it fails t for each violated clause and appends the coverage record of the
// composite and of each member.
func CompositeContract(t testing.TB, composite operation.Action, fx CompositeFixture) {
	t.Helper()
	rec, members, vs := checkComposite(t, composite, fx)
	rec.Test = t.Name()
	for _, v := range vs {
		t.Errorf("operationtest.CompositeContract %q: clause %s (ADR-0005 O7)", rec.Action, v)
	}
	path, err := CoveragePath()
	for _, r := range append(members, rec) {
		r.Test = t.Name()
		if err == nil {
			err = appendRecord(path, r)
		}
	}
	if err != nil {
		t.Errorf("operationtest.CompositeContract %q: coverage record not written (ADR-0005 O6): %v", rec.Action, err)
	}
}

// CheckComposite runs the clauses and returns the violations without failing a test.
func CheckComposite(t testing.TB, composite operation.Action, fx CompositeFixture) []Violation {
	t.Helper()
	_, _, vs := checkComposite(t, composite, fx)
	return vs
}

// memberCall is one run of a member's Plan made by the composite under test.
type memberCall struct {
	action operation.Action // the real member, not the recorder
	pc     operation.PlanContext
	input  operation.Input
	steps  []operation.StepPlan // as the member returned them
}

// recorder stands in for a member in the registry, so every Member call is seen.
type callRecorder struct {
	operation.Action
	calls *[]memberCall
}

func (r callRecorder) Plan(ctx context.Context, pc operation.PlanContext, in operation.Input) ([]operation.StepPlan, error) {
	steps, err := r.Action.Plan(ctx, pc, in)
	*r.calls = append(*r.calls, memberCall{action: r.Action, pc: pc, input: bytes.Clone(in), steps: slices.Clone(steps)})
	return steps, err
}

type observingRecorder struct {
	callRecorder
	operation.Observer
}

// The registry also asks a directory member to name its objects; the recorder must not hide that.
type addressingRecorder struct {
	callRecorder
	operation.Addresser
}

type observingAddressingRecorder struct {
	observingRecorder
	operation.Addresser
}

// pinnedFacts is the composite's PlanContext.Facts in the harness.
type pinnedFacts struct {
	port operation.LiveFacts
	pins authority.Pins
}

func (p pinnedFacts) Facts(ctx context.Context, q authority.FactsQuery) (authority.Facts, error) {
	if p.port == nil {
		return authority.Facts{}, nil
	}
	return p.port.Facts(ctx, p.pins, q)
}

func checkComposite(t testing.TB, composite operation.Action, fx CompositeFixture) (Record, []Record, []Violation) {
	t.Helper()
	rec := Record{At: time.Now().UTC()}
	if composite == nil || composite.Describe().Target != operation.TargetComposite {
		return rec, nil, []Violation{{ClauseDescriptor, "not a composite"}}
	}
	d := composite.Describe()
	rec.Action, rec.Version, rec.Target = d.ID, d.Version, string(d.Target)
	var vs []Violation
	add := func(clause, format string, a ...any) {
		vs = append(vs, Violation{clause, fmt.Sprintf(format, a...)})
	}

	var calls []memberCall
	actions := []operation.Action{composite}
	var members []Record
	have := map[operation.ActionID]bool{}
	for _, m := range fx.Members {
		if m.Action == nil {
			add(ClauseCompositeMember, "nil member action")
			continue
		}
		id := m.Action.Describe().ID
		have[id] = true
		mrec, mvs := check(t, m.Action, m.Fixture)
		members = append(members, mrec)
		for _, v := range mvs {
			add(ClauseCompositeMember, "member %q fails its own Contract: %s", id, v)
		}
		r := callRecorder{Action: m.Action, calls: &calls}
		o, observes := m.Action.(operation.Observer)
		a, addresses := m.Action.(operation.Addresser)
		switch {
		case observes && addresses:
			actions = append(actions, observingAddressingRecorder{observingRecorder{r, o}, a})
		case observes:
			actions = append(actions, observingRecorder{r, o})
		case addresses:
			actions = append(actions, addressingRecorder{r, a})
		default:
			actions = append(actions, r)
		}
	}
	for _, id := range d.Members {
		if !have[id] {
			add(ClauseCompositeMember, "member %q has no fixture, so nothing records its Contract coverage", id)
		}
	}
	finish := func(exercised ...string) (Record, []Record, []Violation) {
		rec.Exercised, rec.Passed = exercised, len(vs) == 0
		for _, v := range vs {
			if !slices.Contains(rec.Violations, v.Clause) {
				rec.Violations = append(rec.Violations, v.Clause)
			}
		}
		return rec, members, vs
	}
	reg, err := operation.NewRegistry(actions...)
	if err != nil {
		add(ClauseDescriptor, "%v", err)
		return finish()
	}
	bound, _ := reg.Lookup(d.ID)

	actor := fx.Actor
	if actor.Validate() != nil {
		actor = authority.Chain{Requester: authority.Principal{ID: "contract-human", Kind: authority.Human}}
	}
	templates := fx.Templates
	if templates == nil {
		templates = &FakeTemplateGate{}
	}
	writes := 0
	if fx.Directory != nil {
		writes = fx.Directory.Writes()
	}
	var noTenant tenant.ID
	if fx.Tenant == noTenant {
		t.Fatal("operationtest: CompositeFixture.Tenant is not set")
	}
	db := &rolledBackDB{}

	// run plans once in a READ ONLY transaction, then replays each member Plan the composite made on the
	// same PlanContext and holds the composite's steps to what those return.
	run := func(what string, plan func(context.Context, operation.PlanContext) ([]operation.StepPlan, error)) ([]operation.StepPlan, bool) {
		var got []operation.StepPlan
		err := db.WithTenant(t.Context(), fx.Tenant, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
				return err
			}
			calls = nil
			var err error
			got, err = plan(ctx, operation.PlanContext{Tx: tx, Facts: pinnedFacts{fx.Facts, fx.Pins}, Pins: fx.Pins, Tenant: fx.Tenant, Actor: actor, Templates: templates})
			made := calls
			for _, c := range made {
				for _, sp := range c.steps {
					if classRank(sp.Reversibility) > classRank(c.action.Describe().Reversibility) {
						add(ClauseCompositeClassCap, "%s: member %q planned a %q step, it declares %q", what, c.action.Describe().ID, sp.Reversibility, c.action.Describe().Reversibility)
					}
				}
			}
			if err != nil {
				return err
			}
			var want []operation.StepPlan
			var by []operation.Descriptor
			for _, c := range made {
				steps, err := c.action.Plan(ctx, c.pc, c.input)
				if err != nil {
					add(ClauseCompositeReplay, "%s: member %q fails when replayed: %v", what, c.action.Describe().ID, err)
					return nil
				}
				for _, sp := range steps {
					want, by = append(want, sp), append(by, c.action.Describe())
				}
			}
			if len(want) != len(got) {
				add(ClauseCompositeReplay, "%s: the composite has %d steps, its members' Plans return %d", what, len(got), len(want))
				return nil
			}
			for i, sp := range got {
				if sp.Member != by[i].ID || sp.MemberVersion != by[i].Version {
					add(ClauseCompositeReplay, "%s: step %d is stamped %q v%d, member %q v%d planned it", what, i, sp.Member, sp.MemberVersion, by[i].ID, by[i].Version)
				}
				if !samePlanned(sp, want[i]) {
					add(ClauseCompositeReplay, "%s: step %d differs from what member %q plans for the same input", what, i, by[i].ID)
				}
			}
			return nil
		})
		if err != nil {
			add(ClauseRun, "%s: %v", what, err)
			return nil, false
		}
		return got, true
	}

	exercised := []string{ClausePlanReadOnly, ClauseCompositeReplay, ClauseCompositeClassCap, ClauseCompositeMember}
	whole, ok := run("Plan", func(ctx context.Context, pc operation.PlanContext) ([]operation.StepPlan, error) {
		return bound.Plan(ctx, pc, bytes.Clone(fx.Input))
	})
	rec.Steps = len(whole)
	if cp, chunked := bound.(operation.ChunkPlanner); chunked && ok {
		n, err := cp.PlanItems(bytes.Clone(fx.Input))
		if err != nil {
			add(ClauseRun, "PlanItems: %v", err)
		}
		var joined []operation.StepPlan
		all := err == nil
		for first := 0; first < n && all; first++ { // one Subject at a time: the finest split
			var part []operation.StepPlan
			part, all = run(fmt.Sprintf("PlanChunk(%d, 1)", first), func(ctx context.Context, pc operation.PlanContext) ([]operation.StepPlan, error) {
				return cp.PlanChunk(ctx, pc, bytes.Clone(fx.Input), first, 1)
			})
			joined = append(joined, part...)
		}
		if all && !slices.EqualFunc(whole, joined, func(a, b operation.StepPlan) bool {
			return a.Member == b.Member && a.MemberVersion == b.MemberVersion && a.Subject == b.Subject && samePlanned(a, b)
		}) {
			add(ClauseCompositeReplay, "PlanChunk over every Subject, concatenated, differs from Plan")
		}
	}

	for _, tx := range db.txs {
		if _, attempts := tx.counts(); attempts > 0 {
			add(ClausePlanReadOnly, "Plan sent %d write statement(s) to the store in its READ ONLY transaction", attempts)
			break
		}
	}
	if fx.Directory != nil && fx.Directory.Writes() != writes {
		add(ClausePlanReadOnly, "Plan wrote to the directory")
	}
	return finish(exercised...)
}

// samePlanned compares everything a member decides about a step, byte for byte; who the step is for
// (Member, MemberVersion, Subject) is the kernel's.
func samePlanned(a, b operation.StepPlan) bool {
	enc := func(sp operation.StepPlan) []byte {
		sp.Member, sp.MemberVersion, sp.Subject = "", 0, step.Subject{}
		out, err := json.Marshal(sp, json.Deterministic(true))
		if err != nil {
			return nil
		}
		return out
	}
	x, y := enc(a), enc(b)
	return x != nil && bytes.Equal(x, y) && reflect.DeepEqual(a.Confirmations, b.Confirmations)
}

func classRank(r operation.Reversibility) int {
	return slices.Index([]operation.Reversibility{operation.Reversible, operation.Lossy, operation.Irreversible}, r)
}
