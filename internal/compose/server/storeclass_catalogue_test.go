package server

import (
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/reports/schedule"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// directoryTargeted are the Store Actions whose steps name a connection, so the authoriser reads their
// targets as directory objects, not as store rows. An Action joins here only if every step it plans has
// a Connection.
var directoryTargeted = map[operation.ActionID]string{
	"connections.hybrid_link.confirm": "a domain naming context and an Entra tenant",
	"connections.hybrid_link.declare": "a domain naming context and an Entra tenant",
	"connections.hybrid_link.remove":  "a domain naming context and an Entra tenant",
}

// The authoriser reads a target class that is not a store class as a directory object and refuses it for
// having no connection, denying the Action to everyone. So every Store Action declares the one class its
// steps target (the runner refuses a step of any other), and that class is a store class.
func TestEveryStoreActionTargetsAStoreClass(t *testing.T) {
	cat := catalogue(t)
	// The reports module registers its schedule Actions only over a real store, so catalogue lacks them.
	schedules, err := (&schedule.Env{Perm: schedule.Permissions{Run: "reports.run", Schedule: "reports.schedule",
		ManageAll: "reports.schedule.manage_all", DeliverExternal: "reports.deliver.external"}}).Actions()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range schedules {
		cat = append(cat, a.Describe())
	}
	for _, v := range storeClassViolations(cat) {
		t.Error(v)
	}
}

func storeClassViolations(cat []operation.Descriptor) []string {
	var bad []string
	for _, d := range cat {
		if _, ok := directoryTargeted[d.ID]; ok || d.Target != operation.TargetStore {
			continue
		}
		switch {
		case d.TargetClass == "":
			bad = append(bad, fmt.Sprintf("%s declares no TargetClass", d.ID))
		case d.TargetClass != rbac.TargetClassTier0Scope && !rbac.IsStoreClass(d.TargetClass):
			bad = append(bad, fmt.Sprintf("%s targets class %q, which is not in rbac's storeClasses", d.ID, d.TargetClass))
		}
	}
	return bad
}
