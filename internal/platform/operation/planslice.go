package operation

import "context"

// planMember runs one member's Plan for a composite (ADR-0005 A1): the one call site of Action.Plan
// that composite planning adds. The member reads through the composite's own PlanContext; only the rule
// that depends on the Action's target kind is the member's: an AD member reads no object whose naming
// context has no pin (rule 5), which a composite's own reader cannot require.
func planMember(ctx context.Context, member Action, pc PlanContext, in Input) ([]StepPlan, error) {
	// Asserted to an interface, not to pinnedReader: the reader carries a tenant.ID (ADR-0002 rule 5).
	if r, ok := pc.Facts.(memberPinner); ok {
		pc.Facts = r.forMember(member.Describe().Target == TargetAD)
	}
	return member.Plan(ctx, pc, in)
}

// memberPinner is a Facts port that can restate its AD-pin rule for one member of a composite.
type memberPinner interface {
	forMember(ad bool) PinnedFacts
}

func (p pinnedReader) forMember(ad bool) PinnedFacts {
	p.ad = ad
	return p
}
