package helpdesk

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/module/moduletest"
)

func Test_module_identity(t *testing.T) {
	m := New(platform.Deps{}, directory.Services{})
	if m.ID() != ModuleID || ModuleID != "helpdesk" || m.Requires() != nil {
		t.Fatalf("module = %q requires %v", m.ID(), m.Requires())
	}
}

func Test_degraded_module_still_contributes_tag_and_permission(t *testing.T) {
	c, err := moduletest.Register(New(platform.Deps{}, directory.Services{}))
	if err != nil {
		t.Fatal(err)
	}
	if got := c.API(); len(got) != 1 || got[0].Tag() != "helpdesk" {
		t.Fatalf("API contributions = %v", got)
	}
	if got := c.Permissions(); len(got) != 1 || string(got[0]) != VerifyPermission {
		t.Fatalf("permissions = %v", got)
	}
}
