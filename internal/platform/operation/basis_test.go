package operation

import (
	"context"
	"errors"
	"testing"
)

type basisFake struct {
	deny  map[string]bool // coverage key -> refuse
	calls int
}

func (b *basisFake) Authorise(_ context.Context, _ Approval, coverage []string) error {
	b.calls++
	for _, k := range coverage {
		if b.deny[k] {
			return errors.New("not the manager")
		}
	}
	return nil
}

func TestBasisUnionMustCoverAllItems(t *testing.T) {
	const ph = "hash-1"
	dec := func(hash string, keys ...string) BasisDecision {
		return BasisDecision{PlanHash: hash, Coverage: keys}
	}
	tests := []struct {
		name      string
		decisions []BasisDecision
		required  []string
		deny      map[string]bool
		want      error
	}{
		{"one decision covers all", []BasisDecision{dec(ph, "a", "b")}, []string{"a", "b"}, nil, nil},
		{"two decisions union covers all", []BasisDecision{dec(ph, "a"), dec(ph, "b")}, []string{"b", "a"}, nil, nil},
		{"overlapping decisions", []BasisDecision{dec(ph, "a", "b"), dec(ph, "b")}, []string{"a", "b"}, nil, nil},
		{"duplicate required keys", []BasisDecision{dec(ph, "a")}, []string{"a", "a"}, nil, nil},
		{"one item uncovered", []BasisDecision{dec(ph, "a")}, []string{"a", "b"}, nil, ErrBasisCoverage},
		{"extra key not in operation", []BasisDecision{dec(ph, "a", "z")}, []string{"a"}, nil, ErrBasisCoverage},
		{"no decisions", nil, []string{"a"}, nil, ErrBasisCoverage},
		{"empty requirement", []BasisDecision{dec(ph, "a")}, nil, nil, ErrBasisCoverage},
		{"decision covers nothing", []BasisDecision{dec(ph, "a"), dec(ph)}, []string{"a"}, nil, ErrBasisCoverage},
		{"stale plan hash", []BasisDecision{dec(ph, "a"), dec("old", "b")}, []string{"a", "b"}, nil, ErrBasisPlanHash},
		{"basis refuses a key", []BasisDecision{dec(ph, "a", "b")}, []string{"a", "b"}, map[string]bool{"b": true}, ErrNotApprover},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkBasisDecisions(context.Background(), HoldGate, ph, &basisFake{deny: tc.deny}, tc.decisions, tc.required)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestBasisCannotReleaseKernelHold(t *testing.T) {
	for _, r := range []HoldReason{HoldNone, HoldBlastRadius, HoldIrreversible, HoldStepUp, HoldUndoNeededAppr, HoldReason("bulk_threshold"), HoldReason("itsm_origin"), HoldReason("unknown")} {
		t.Run(string(r), func(t *testing.T) {
			b := &basisFake{}
			err := checkBasisDecisions(context.Background(), r, "h", b,
				[]BasisDecision{{PlanHash: "h", Coverage: []string{"a"}}}, []string{"a"})
			if !errors.Is(err, ErrBasisNotApplicable) || !errors.Is(err, ErrNotApprover) {
				t.Fatalf("err = %v, want ErrBasisNotApplicable (an ErrNotApprover)", err)
			}
			if b.calls != 0 {
				t.Fatal("basis consulted for a kernel hold")
			}
		})
	}
	if err := checkBasisDecisions(context.Background(), HoldGate, "h", nil,
		[]BasisDecision{{PlanHash: "h", Coverage: []string{"a"}}}, []string{"a"}); !errors.Is(err, ErrNotApprover) {
		t.Fatalf("nil basis: %v", err)
	}
}
