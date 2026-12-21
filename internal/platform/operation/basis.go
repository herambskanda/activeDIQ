package operation

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// ApproverBasis is supplied by the approval gate for operations held on its behalf (ADR-0005,
// Amendment 2026-12-09 (M2d-F1), K4). Authorise reports whether the principal may decide for the
// given coverage keys; it returns nil or an error, never a reason that names a person's attributes.
// The basis replaces requireApproverScope only when HoldReason == HoldGate; it never releases a
// kernel hold.
type ApproverBasis interface {
	Authorise(ctx context.Context, p Approval, coverage []string) error
}

// BasisDecision is one decision of a stage's decision set: the approver, the plan hash they saw and
// the coverage keys they decided (A5: an item's Subject when it has one, else its target GUID).
type BasisDecision struct {
	Approval Approval
	PlanHash string
	Coverage []string
}

// ErrBasisNotApplicable is returned when an approver basis is offered for a hold the gate does not
// own. It wraps ErrNotApprover: the kernel's own single approval is the only way out of such a hold.
var ErrBasisNotApplicable = fmt.Errorf("%w: an approver basis releases only a gate hold", ErrNotApprover)

// ErrBasisCoverage is returned when the union of the decided coverage keys is not equal to the
// operation's coverage keys. It wraps ErrNotApprover.
var ErrBasisCoverage = fmt.Errorf("%w: decided coverage differs from the operation's coverage", ErrNotApprover)

// ErrBasisPlanHash is returned when a decision names a plan hash other than the operation's.
var ErrBasisPlanHash = errors.New("operation: decision is for a different plan")

// checkBasisDecisions is the pure part of K4. For a decision set it checks, in this order: the hold
// is a gate hold; every decision names the operation's plan hash; the basis authorises every
// decision for its own coverage keys; the union of decided keys equals required exactly (a missing
// key and an extra key both fail, and an empty requirement is refused). The kernel does not trust
// the gate's word on coverage.
func checkBasisDecisions(ctx context.Context, reason HoldReason, planHash string, basis ApproverBasis,
	decisions []BasisDecision, required []string) error {
	if reason != HoldGate {
		return fmt.Errorf("%w (hold %q)", ErrBasisNotApplicable, reason)
	}
	if basis == nil {
		return fmt.Errorf("%w: no approver basis", ErrNotApprover)
	}
	return checkCoverage(planHash, decisions, required, func(d BasisDecision) error {
		if err := basis.Authorise(ctx, d.Approval, d.Coverage); err != nil {
			return fmt.Errorf("%w: %w", ErrNotApprover, err)
		}
		return nil
	})
}

// checkCoverage requires every decision to name planHash and cover something, authorise (when set) to
// accept it, and the union of the decided keys to equal required exactly.
func checkCoverage(planHash string, decisions []BasisDecision, required []string, authorise func(BasisDecision) error) error {
	if len(required) == 0 || len(decisions) == 0 {
		return fmt.Errorf("%w: nothing to cover", ErrBasisCoverage)
	}
	union := map[string]struct{}{}
	for _, d := range decisions {
		if d.PlanHash != planHash {
			return ErrBasisPlanHash
		}
		if len(d.Coverage) == 0 {
			return fmt.Errorf("%w: a decision covers nothing", ErrBasisCoverage)
		}
		if authorise != nil {
			if err := authorise(d); err != nil {
				return err
			}
		}
		for _, k := range d.Coverage {
			union[k] = struct{}{}
		}
	}
	want := slices.Clone(required)
	slices.Sort(want)
	want = slices.Compact(want)
	if len(union) != len(want) {
		return ErrBasisCoverage
	}
	for _, k := range want {
		if _, ok := union[k]; !ok {
			return ErrBasisCoverage
		}
	}
	return nil
}
