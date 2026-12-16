package operation

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

type voOut struct{ Object string }

// voAction defines a directory Action whose Verify answers v, with or without a Created hook.
func voAction(t *testing.T, v Verdict, created bool) Action {
	t.Helper()
	ty := Typed[in, payload, voOut]{
		Descriptor: Descriptor{ID: "objects.user.create", Version: 1, Permission: "p", ScopeClass: authz.ScopeTenant, Input: "i", Target: TargetAD, Reversibility: Reversible, AuditKind: "k"},
		Plan:       func(context.Context, PlanContext, in) ([]TypedStep[payload], error) { return nil, nil },
		Apply:      func(context.Context, step.Step, TypedStep[payload]) (voOut, error) { return voOut{}, nil },
		Verify: func(context.Context, step.Step, TypedStep[payload], voOut) (Verdict, error) {
			return v, nil
		},
		Inverse: func(TypedStep[payload], voOut) (in, error) { return in{}, nil },
		Observe: func(context.Context, authority.Pins, TypedStep[payload], time.Time) (Observation, error) {
			return ObservedBefore, nil
		},
		Addressed: func(in) []AddressedRef { return nil },
	}
	if created {
		ty.Created = func(o voOut) string { return o.Object }
	}
	a, err := Define(ty)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

const (
	voA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	voB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

func TestVerdictObject(t *testing.T) {
	plan := StepPlan{Target: authority.TargetRef{GUID: pcObj}, Payload: []byte(`{}`)}
	payloadOf := func(g string) Outcome {
		if g == "" {
			return Outcome{}
		}
		return Outcome{Payload: []byte(`{"Object":"` + g + `"}`)}
	}
	cases := map[string]struct {
		created    bool
		v          Verdict
		reported   string
		wantOK     bool
		wantReason string
		wantObject string
	}{
		"non-create takes the plan target":      {v: Verdict{OK: true}, wantOK: true, wantObject: pcObj},
		"non-create failed has no object":       {v: Verdict{Reason: "x", Object: voA}, wantReason: "x"},
		"create confirmed":                      {created: true, v: Verdict{OK: true, Object: voA}, reported: voA, wantOK: true, wantObject: voA},
		"create confirmed, other case":          {created: true, v: Verdict{OK: true, Object: voA}, reported: "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", wantOK: true, wantObject: voA},
		"create mismatch":                       {created: true, v: Verdict{OK: true, Object: voB}, reported: voA, wantReason: "created_object_mismatch"},
		"create without object":                 {created: true, v: Verdict{OK: true}, reported: voA, wantReason: "created_object_unknown"},
		"create object not a uuid":              {created: true, v: Verdict{OK: true, Object: "x"}, reported: voA, wantReason: "created_object_unknown"},
		"create with empty payload (deferred)":  {created: true, v: Verdict{OK: true, Object: voA}, wantReason: "created_object_unknown"},
		"create reported not a uuid":            {created: true, v: Verdict{OK: true, Object: voA}, reported: "x", wantReason: "created_object_mismatch"},
		"create failed verify keeps its reason": {created: true, v: Verdict{Reason: "target_gone", Object: voA}, reported: voA, wantReason: "target_gone"},
	}
	for name, c := range cases {
		var unminted step.Step // the zero token: Verify reads no step here, and O1 forbids building one
		got, err := voAction(t, c.v, c.created).Verify(context.Background(), unminted, plan, payloadOf(c.reported))
		if err != nil || got.OK != c.wantOK || got.Reason != c.wantReason || got.Object != c.wantObject {
			t.Errorf("%s: verdict %+v, err %v", name, got, err)
		}
	}
}

func TestRefsOnlyFromAHook(t *testing.T) {
	a := voAction(t, Verdict{OK: true}, false)
	if _, ok := a.(RefRecorder).Ref(StepPlan{Payload: []byte(`{}`)}, pcObj); ok {
		t.Fatal("an Action without a Refs hook records nothing")
	}
}
