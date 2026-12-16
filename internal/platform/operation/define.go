package operation

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// Typed is the typed shape of an Action: modules write these functions and never handle untyped
// input. In, P (the step payload) and Out must be encodable as JSON, which the canonical form of the
// plan hash is built over.
type Typed[In, P, Out any] struct {
	Descriptor Descriptor
	Plan       func(ctx context.Context, pc PlanContext, in In) ([]TypedStep[P], error)
	Apply      func(ctx context.Context, s step.Step, p TypedStep[P]) (Out, error)
	Verify     func(ctx context.Context, s step.Step, p TypedStep[P], o Out) (Verdict, error)
	Inverse    func(p TypedStep[P], o Out) (In, error)
	// Observe reads the target back on the pinned DC for reconciliation (rule 6). A Directory Action
	// must provide it; a Store Action must not.
	Observe func(ctx context.Context, pins authority.Pins, p TypedStep[P], claimedAt time.Time) (Observation, error)
	// Tier0 returns the connector's step-9 report (ApplyResponse.tier0_after_write) from the typed
	// outcome. A Directory Action fills it from client.Result.Tier0AfterWrite.
	Tier0 func(o Out) []step.Tier0Finding
	// Touched returns the objects besides the target that the step's typed change touches; the
	// server's Tier-0 re-read covers each of them (ADR-0005 rule 7).
	Touched func(p TypedStep[P]) []authority.TargetRef
	// AlsoAuthorize returns further objects the pipeline must authorise, live, for the same permission
	// at Plan and again immediately before Apply (ADR-0005 rule 7), besides the step's target: a
	// move's destination parent. Each is refused or allowed exactly like the target, tier0 included.
	AlsoAuthorize func(p TypedStep[P]) []authority.TargetRef
	// Addressed names the objects of an input before Plan: the kernel decides from the synced inventory
	// which of them the requester may touch, and which naming contexts need a DC, before any directory
	// read (ADR-0005 amendment M2b-F4K P1). REQUIRED for a directory Action; for a create it is the
	// parent container, since the new object has no GUID yet. A function of the decoded input only.
	Addressed func(in In) []AddressedRef
	// NoRefs declares that the Action names no object at all. Only an Action id listed in
	// addressed-none.json may set it; the registry refuses any other.
	NoRefs bool
	// Created marks a create: it returns the GUID Apply reported. The Verify of such an Action must locate
	// the object itself and answer it in Verdict.Object; the two must be the same object.
	Created func(o Out) string
	// Refs is the directory ref a verified create, move or restore leaves (P7), for an object the inventory
	// has not synced yet. object is the confirmed Verdict.Object. false records nothing.
	Refs func(p TypedStep[P], object string) (DirectoryRef, bool)
}

// RefRecorder is an Action whose verified steps may leave a directory ref.
type RefRecorder interface {
	Ref(p StepPlan, object string) (DirectoryRef, bool)
}

// Ref implements RefRecorder.
func (d defined[In, P, Out]) Ref(p StepPlan, object string) (DirectoryRef, bool) {
	if d.t.Refs == nil {
		return DirectoryRef{}, false
	}
	ts, err := d.unpack(p)
	if err != nil {
		return DirectoryRef{}, false
	}
	return d.t.Refs(ts, object)
}

// TypedStep is a StepPlan with a typed payload.
type TypedStep[P any] struct {
	Plan    StepPlan
	Payload P
}

type defined[In, P, Out any] struct{ t Typed[In, P, Out] }

// Define turns typed functions into an Action. It refuses a definition with a missing function.
func Define[In, P, Out any](t Typed[In, P, Out]) (Action, error) {
	if t.Plan == nil || t.Apply == nil || t.Verify == nil || t.Inverse == nil {
		return nil, fmt.Errorf("%w: %q lacks Plan, Apply, Verify or Inverse", ErrInvalid, t.Descriptor.ID)
	}
	if err := t.Descriptor.validate(); err != nil {
		return nil, err
	}
	if t.Descriptor.Target != TargetStore && t.Observe == nil {
		return nil, fmt.Errorf("%w: directory action %q needs Observe for reconciliation", ErrInvalid, t.Descriptor.ID)
	}
	if t.Descriptor.Target != TargetStore && t.Addressed == nil && !t.NoRefs {
		return nil, fmt.Errorf("%w: directory action %q needs Addressed (or NoRefs listed in addressed-none.json)", ErrInvalid, t.Descriptor.ID)
	}
	if t.Addressed != nil && t.NoRefs {
		return nil, fmt.Errorf("%w: %q sets both Addressed and NoRefs", ErrInvalid, t.Descriptor.ID)
	}
	if t.Observe != nil {
		return definedObserver[In, P, Out]{defined[In, P, Out]{t}}, nil
	}
	return defined[In, P, Out]{t}, nil
}

// definedObserver is a defined Action that also implements Observer.
type definedObserver[In, P, Out any] struct{ defined[In, P, Out] }

func (d definedObserver[In, P, Out]) Observe(ctx context.Context, pins authority.Pins, p StepPlan, claimedAt time.Time) (Observation, error) {
	ts, err := d.unpack(p)
	if err != nil {
		return "", err
	}
	return d.t.Observe(ctx, pins, ts, claimedAt)
}

func (d defined[In, P, Out]) Describe() Descriptor { return d.t.Descriptor }

func (d defined[In, P, Out]) Plan(ctx context.Context, pc PlanContext, in Input) ([]StepPlan, error) {
	var typed In
	if err := json.Unmarshal(in, &typed, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: input does not decode", ErrInvalid)
	}
	steps, err := d.t.Plan(ctx, pc, typed)
	if err != nil {
		return nil, err
	}
	out := make([]StepPlan, 0, len(steps))
	for _, s := range steps {
		b, err := json.Marshal(s.Payload, json.Deterministic(true))
		if err != nil {
			return nil, fmt.Errorf("%w: payload does not encode", ErrInvalid)
		}
		p := s.Plan
		p.Payload = b
		out = append(out, p)
	}
	return out, nil
}

func (d defined[In, P, Out]) unpack(p StepPlan) (TypedStep[P], error) {
	var payload P
	if err := json.Unmarshal(p.Payload, &payload); err != nil {
		return TypedStep[P]{}, fmt.Errorf("%w: payload does not decode", ErrInvalid)
	}
	return TypedStep[P]{Plan: p, Payload: payload}, nil
}

func (d defined[In, P, Out]) Apply(ctx context.Context, s step.Step, p StepPlan) (Outcome, error) {
	ts, err := d.unpack(p)
	if err != nil {
		return Outcome{}, err
	}
	out, err := d.t.Apply(ctx, s, ts)
	if err != nil {
		return Outcome{}, err
	}
	b, err := json.Marshal(out, json.Deterministic(true))
	if err != nil {
		return Outcome{}, fmt.Errorf("%w: outcome does not encode", ErrInvalid)
	}
	o := Outcome{Payload: b}
	if d.t.Tier0 != nil {
		o.Tier0 = d.t.Tier0(out)
	}
	return o, nil
}

// declaresNoRefs implements noRefsAction.
func (d defined[In, P, Out]) declaresNoRefs() bool { return d.t.NoRefs }

// Addressed implements Addresser for a single Action: the one unit, first 0 and n 1. A caller-supplied
// object is resolved by preauth from the inventory, not here, so inv is unused. A bulk Action implements
// Addresser itself (F5).
func (d defined[In, P, Out]) Addressed(_ context.Context, in Input, _ InventoryReader, first, n int) ([]Addressed, error) {
	if first != 0 || n != 1 {
		return nil, fmt.Errorf("%w: a single action has one unit", ErrInvalid)
	}
	var typed In
	if err := json.Unmarshal(in, &typed, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("%w: input does not decode", ErrInvalid)
	}
	if d.t.Addressed == nil {
		return []Addressed{{Unit: 0}}, nil
	}
	return []Addressed{{Unit: 0, Refs: d.t.Addressed(typed)}}, nil
}

// Touched implements Toucher.
func (d defined[In, P, Out]) Touched(p StepPlan) []authority.TargetRef {
	if d.t.Touched == nil {
		return nil
	}
	ts, err := d.unpack(p)
	if err != nil {
		return nil
	}
	return d.t.Touched(ts)
}

// AlsoAuthorize implements AlsoAuthorizer.
func (d defined[In, P, Out]) AlsoAuthorize(p StepPlan) []authority.TargetRef {
	if d.t.AlsoAuthorize == nil {
		return nil
	}
	ts, err := d.unpack(p)
	if err != nil {
		return nil
	}
	return d.t.AlsoAuthorize(ts)
}

func (d defined[In, P, Out]) Verify(ctx context.Context, s step.Step, p StepPlan, o Outcome) (Verdict, error) {
	ts, err := d.unpack(p)
	if err != nil {
		return Verdict{}, err
	}
	out, err := decodeOutcome[Out](o)
	if err != nil {
		return Verdict{}, err
	}
	v, err := d.t.Verify(ctx, s, ts, out)
	if err != nil {
		return v, err
	}
	return d.confirmObject(v, p, out), nil
}

// confirmObject is the generic half of the created-GUID carrier (P7). A failed verdict carries no object. A
// non-create's object is the step target. A create's object must be the one Verify located, and the same
// object Apply reported, compared as parsed UUIDs; a verdict that cannot show both is a verify failure.
func (d defined[In, P, Out]) confirmObject(v Verdict, p StepPlan, out Out) Verdict {
	switch {
	case !v.OK:
		v.Object = ""
		return v
	case d.t.Created == nil:
		if v.Object == "" {
			v.Object = p.Target.GUID
		}
		return v
	}
	located, reported := strings.ToLower(v.Object), strings.ToLower(d.t.Created(out))
	if !uuidText.MatchString(located) || reported == "" {
		return Verdict{Reason: "created_object_unknown"}
	}
	if reported != located {
		return Verdict{Reason: "created_object_mismatch"}
	}
	return v
}

func (d defined[In, P, Out]) Inverse(p StepPlan, o Outcome) (Input, error) {
	ts, err := d.unpack(p)
	if err != nil {
		return nil, err
	}
	out, err := decodeOutcome[Out](o)
	if err != nil {
		return nil, err
	}
	in, err := d.t.Inverse(ts, out)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(in, json.Deterministic(true))
	if err != nil {
		return nil, fmt.Errorf("%w: inverse does not encode", ErrInvalid)
	}
	return b, nil
}

// decodeOutcome decodes an Apply outcome. A step recovered by reconciliation has no payload, because the
// write's reply was lost with the worker; the Action then gets the zero Out and must verify against the
// directory, not against the reply.
func decodeOutcome[Out any](o Outcome) (Out, error) {
	var out Out
	if len(o.Payload) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(o.Payload, &out); err != nil {
		return out, fmt.Errorf("%w: outcome does not decode", ErrInvalid)
	}
	return out, nil
}
