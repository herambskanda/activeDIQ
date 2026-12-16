package operation

import (
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// stepdesc.go is the one place that knows which Descriptor and which identity a step of a plan has
// (ADR-0005 A2, owned by M2c-F0). Nothing else assigns a StepPlan's Member, MemberVersion or Subject.

// stampMember marks sp as planned by the member d for subject. It overwrites whatever the member set.
func stampMember(sp *StepPlan, d Descriptor, subject step.Subject) {
	sp.Member, sp.MemberVersion, sp.Subject = d.ID, d.Version, subject
}

// checkMemberStep holds a member's step to the member's own caps: checkPlan sees only the composite's,
// which is the worst of all its members.
func checkMemberStep(sp StepPlan, d Descriptor) error {
	if sp.Reversibility.rank() < 0 || sp.Reversibility.rank() > d.Reversibility.rank() {
		return fmt.Errorf("has a reversibility class beyond its descriptor's")
	}
	if d.TargetClass != "" && sp.Target.Class != d.TargetClass {
		return fmt.Errorf("targets class %q, the member declares %q", sp.Target.Class, d.TargetClass)
	}
	return nil
}

// preauthPerms is the permissions preauth decides one addressed object under. For a single Action it is the
// Action's own permission; a composite adds its members' (M2c-F0 owns this file and extends this function).
// M2c-F0 S8 must do that before SubmitDirectory stops refusing composites: preauth addresses the objects
// from the members and authorises the member permissions (a composite over an out-of-scope object is
// refused as not found). Until then this returns only the composite's own permission.
func preauthPerms(d Descriptor) []authz.Permission {
	return []authz.Permission{d.Permission}
}
