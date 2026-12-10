package operation

import "github.com/skenzeriq/activediq/internal/platform/operation/step"

// stepdesc.go is the one place that knows which Descriptor and which identity a step of a plan has
// (ADR-0005 A2, owned by M2c-F0). Nothing else assigns a StepPlan's Member, MemberVersion or Subject.

// stampMember marks sp as planned by the member d for subject. It overwrites whatever the member set.
func stampMember(sp *StepPlan, d Descriptor, subject step.Subject) {
	sp.Member, sp.MemberVersion, sp.Subject = d.ID, d.Version, subject
}
