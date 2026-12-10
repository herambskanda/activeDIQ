package operation

import "context"

// planMember runs one member's Plan for a composite (ADR-0005 A1): the one call site of Action.Plan
// that composite planning adds. The member reads through the composite's own PlanContext; only the rule
// that depends on the Action's target kind is the member's: an AD member reads no object whose naming
// context has no pin (rule 5), which a composite's own reader cannot require.
func planMember(ctx context.Context, member Action, pc PlanContext, in Input) ([]StepPlan, error) {
	if r, ok := pc.Facts.(pinnedReader); ok {
		r.ad = member.Describe().Target == TargetAD
		pc.Facts = r
	}
	return member.Plan(ctx, pc, in)
}
