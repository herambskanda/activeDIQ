package operation

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"maps"
	"slices"
	"sync"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// DefineComposite builds a composite (ADR-0005 A1) from a Plan function that returns no steps: it names
// member Plans through pc.Member and the kernel takes the steps it accumulated as the composite's plan.
// A composite has no Apply, Verify or Inverse of its own; all three refuse. NewRegistry validates the
// Descriptor, binds the Members it names, and refuses a TargetComposite Action not built here, so no
// composite can hand the kernel a step of its own making.
func DefineComposite[In any](d Descriptor, plan func(context.Context, PlanContext, In) error) Action {
	d.Members = slices.Clone(d.Members)
	c := composite[In]{d: d}
	if plan != nil {
		c.plan = func(ctx context.Context, pc PlanContext, in In, _, _ int) error { return plan(ctx, pc, in) }
	}
	return c
}

// DefineChunkedComposite is DefineComposite for a composite over many Subjects (ChunkPlanner). count is
// the number of Subjects the input names and plan plans Subjects [first, first+n). The whole-input Plan is
// plan over [0, count), so the two paths cannot be written apart.
func DefineChunkedComposite[In any](d Descriptor, count func(In) (int, error), plan func(ctx context.Context, pc PlanContext, in In, first, n int) error) Action {
	d.Members = slices.Clone(d.Members)
	return chunkedComposite[In]{composite[In]{d: d, count: count, plan: plan}}
}

// compositeAction is implemented only by the two types above: an Action outside this package cannot
// satisfy it, even by embedding one of them as an Action.
type compositeAction interface {
	Action
	complete() bool
	bind(members map[ActionID]Action) Action
}

type composite[In any] struct {
	d       Descriptor
	count   func(In) (int, error) // nil unless chunked
	plan    func(context.Context, PlanContext, In, int, int) error
	members map[ActionID]Action // bound by NewRegistry; nil: unregistered, cannot plan
}

func (c composite[In]) complete() bool { return c.plan != nil }

func (c composite[In]) bind(m map[ActionID]Action) Action {
	c.members = m
	return c
}

func (c composite[In]) Describe() Descriptor {
	d := c.d
	d.Members = slices.Clone(d.Members)
	return d
}

func (c composite[In]) decode(in Input) (In, error) {
	var typed In
	if err := json.Unmarshal(in, &typed, json.RejectUnknownMembers(true)); err != nil {
		return typed, fmt.Errorf("%w: input does not decode", ErrInvalid)
	}
	return typed, nil
}

func (c composite[In]) Plan(ctx context.Context, pc PlanContext, in Input) ([]StepPlan, error) {
	typed, err := c.decode(in)
	if err != nil {
		return nil, err
	}
	return c.accumulate(ctx, pc, typed, 0, 0)
}

// accumulate runs the composite's plan function and returns what its member calls planned.
func (c composite[In]) accumulate(ctx context.Context, pc PlanContext, in In, first, n int) ([]StepPlan, error) {
	if c.plan == nil || c.members == nil {
		return nil, fmt.Errorf("%w: composite %q is not registered", ErrInvalid, c.d.ID)
	}
	// The composite gets its own copy of pc, and members get the one the kernel handed in: whatever the
	// composite changes (Facts, Pins, Actor, ctx) cannot reach a member's Plan.
	acc := &composition{ctx: ctx, pc: pc, members: c.members}
	view := pc.isolated()
	view.comp = acc
	err := c.plan(ctx, view, in, first, n)
	steps, merr := acc.seal()
	switch {
	case err != nil:
		return nil, err
	case merr != nil:
		return nil, merr // a composite that drops a member's error does not get a partial plan
	case len(steps) == 0:
		return nil, fmt.Errorf("%w: composite %q planned no member step", ErrInvalid, c.d.ID)
	}
	return steps, nil
}

func (composite[In]) Apply(context.Context, step.Step, StepPlan) (Outcome, error) {
	return Outcome{}, errNoCompositeStep
}

func (composite[In]) Verify(context.Context, step.Step, StepPlan, Outcome) (Verdict, error) {
	return Verdict{}, errNoCompositeStep
}

func (composite[In]) Inverse(StepPlan, Outcome) (Input, error) { return nil, errNoCompositeStep }

var errNoCompositeStep = fmt.Errorf("%w: a composite has no step of its own", ErrInvalid)

type chunkedComposite[In any] struct{ composite[In] }

func (c chunkedComposite[In]) complete() bool { return c.plan != nil && c.count != nil }

func (c chunkedComposite[In]) bind(m map[ActionID]Action) Action {
	c.members = m
	return c
}

func (c chunkedComposite[In]) Plan(ctx context.Context, pc PlanContext, in Input) ([]StepPlan, error) {
	typed, err := c.decode(in)
	if err != nil {
		return nil, err
	}
	n, err := c.count(typed)
	if err != nil {
		return nil, err
	}
	if n < 1 {
		return nil, fmt.Errorf("%w: composite %q input names no Subject", ErrInvalid, c.d.ID)
	}
	return c.accumulate(ctx, pc, typed, 0, n)
}

// PlanItems implements ChunkPlanner: the number of Subjects the input names.
func (c chunkedComposite[In]) PlanItems(in Input) (int, error) {
	typed, err := c.decode(in)
	if err != nil {
		return 0, err
	}
	return c.count(typed)
}

// PlanChunk implements ChunkPlanner over Subjects [first, first+n); it returns all their steps.
func (c chunkedComposite[In]) PlanChunk(ctx context.Context, pc PlanContext, in Input, first, n int) ([]StepPlan, error) {
	typed, err := c.decode(in)
	if err != nil {
		return nil, err
	}
	if first < 0 || n < 1 {
		return nil, fmt.Errorf("%w: composite %q chunk [%d, +%d)", ErrInvalid, c.d.ID, first, n)
	}
	return c.accumulate(ctx, pc, typed, first, n)
}

// composition is the kernel-held accumulator of one composite Plan (ADR-0005 A1, B1). A composite holds
// a pointer to it through its PlanContext and can reach nothing in it.
type composition struct {
	mu      sync.Mutex // also serialises member Plans: they share one transaction
	ctx     context.Context
	pc      PlanContext // the kernel's, never handed to the composite
	members map[ActionID]Action
	steps   []StepPlan
	err     error // the first member refusal or failure
	sealed  bool
}

func (c *composition) seal() ([]StepPlan, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sealed = true
	return c.steps, c.err
}

// isolated is pc with its own copy of everything a holder could write through.
func (pc PlanContext) isolated() PlanContext {
	pc.Pins = maps.Clone(pc.Pins)
	pc.Actor = authority.Chain{Requester: pc.Actor.Requester, Via: slices.Clone(pc.Actor.Via)}
	pc.comp = nil
	return pc
}

// Member is the only way a composite makes member steps (ADR-0005 A1). It runs the member's own Plan for
// in, on the composite's transaction, PlanContext and ctx, and appends a copy of each step, stamped with
// the member, its version and subject, to the kernel-held accumulator. The caller gets the number of
// steps only. It refuses an id that is not in the composite's Members, and a step whose class or target
// class the member does not declare. After one member fails, every further call returns that error.
func (pc PlanContext) Member(ctx context.Context, id ActionID, subject step.Subject, in Input) (int, error) {
	c := pc.comp
	if c == nil {
		return 0, fmt.Errorf("%w: Member is only available inside a composite's Plan", ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sealed {
		return 0, fmt.Errorf("%w: Member called after the composite's Plan returned", ErrInvalid)
	}
	if c.err != nil {
		return 0, c.err
	}
	n, err := c.add(id, subject, bytes.Clone(in))
	if err != nil {
		c.err = err
	}
	return n, err
}

func (c *composition) add(id ActionID, subject step.Subject, in Input) (int, error) {
	a, ok := c.members[id]
	if !ok {
		return 0, fmt.Errorf("%w: %q is not a member of this composite", ErrInvalid, id)
	}
	steps, err := planMember(c.ctx, a, c.pc.isolated(), in)
	if err != nil {
		return 0, err
	}
	d := a.Describe()
	for i, sp := range steps {
		// The member's own caps: checkPlan sees only the composite's, which is the worst of them all.
		if sp.Reversibility.rank() < 0 || sp.Reversibility.rank() > d.Reversibility.rank() {
			return 0, fmt.Errorf("%w: step %d of member %q has a reversibility class beyond its descriptor's", ErrInvalid, i, id)
		}
		if d.TargetClass != "" && sp.Target.Class != d.TargetClass {
			return 0, fmt.Errorf("%w: step %d of member %q targets class %q, the member declares %q", ErrInvalid, i, id, sp.Target.Class, d.TargetClass)
		}
		cp := cloneStep(sp)
		stampMember(&cp, d, subject)
		c.steps = append(c.steps, cp)
	}
	return len(steps), nil
}

// cloneStep is a deep copy: a member's step may alias memory the composite still holds (its input).
func cloneStep(sp StepPlan) StepPlan {
	sp.Diff = slices.Clone(sp.Diff)
	for i := range sp.Diff {
		sp.Diff[i].Before = slices.Clone(sp.Diff[i].Before)
		sp.Diff[i].After = slices.Clone(sp.Diff[i].After)
	}
	sp.Preconditions = slices.Clone(sp.Preconditions)
	sp.Payload = bytes.Clone(sp.Payload)
	sp.Confirmations = slices.Clone(sp.Confirmations)
	for i := range sp.Confirmations {
		sp.Confirmations[i].Items = slices.Clone(sp.Confirmations[i].Items)
	}
	return sp
}
