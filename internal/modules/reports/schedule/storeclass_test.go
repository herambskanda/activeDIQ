package schedule

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// The reports module registers its schedule Actions only over a real store, so the server catalogue test
// cannot see them (and compose/server may not import a module). Same rule as that test: every Store Action
// declares one TargetClass, and it is a store class, or the authoriser denies the Action to everyone.
func TestScheduleActionsTargetAStoreClass(t *testing.T) {
	acts, err := (&Env{Perm: Permissions{Run: "reports.run", Schedule: "reports.schedule",
		ManageAll: "reports.schedule.manage_all", DeliverExternal: "reports.deliver.external"}}).Actions()
	if err != nil {
		t.Fatal(err)
	}
	if len(acts) == 0 {
		t.Fatal("no schedule Actions")
	}
	for _, a := range acts {
		d := a.Describe()
		if d.Target != operation.TargetStore {
			continue
		}
		if d.TargetClass == "" || (d.TargetClass != rbac.TargetClassTier0Scope && !rbac.IsStoreClass(d.TargetClass)) {
			t.Errorf("%s targets class %q, which is not a store class", d.ID, d.TargetClass)
		}
	}
}
