package helpdesk

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/platform"
)

func Test_module_identity(t *testing.T) {
	m := New(platform.Deps{}, directory.Services{})
	if m.ID() != ModuleID || ModuleID != "helpdesk" || m.Requires() != nil {
		t.Fatalf("module = %q requires %v", m.ID(), m.Requires())
	}
}
