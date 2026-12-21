package requests

import "testing"

// A re-plan that finds everything blocked completes with result=plan_failed and no counts: FR-24 closes
// the Request as failed, never completed.
func TestFromOperationPlanFailed(t *testing.T) {
	to, out, ok := FromOperation(StateApproved, OpCompleted, OperationResult{Result: ResultPlanFailed})
	if !ok || to != StateClosed || out != OutcomeFailed {
		t.Fatalf("got %s %q %v", to, out, ok)
	}
}
