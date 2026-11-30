package server

import (
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/authz"
)

// T-2530: `account init-local` does not run the boot-time registerScopeClasses, so it declares the scope
// class of every permission the install-time console roles carry itself; an unregistered permission is
// platform-only and CreateRole refuses the role (ErrInvalidGrant).
func TestRegisterConsoleRoleScopesCoversEveryConsoleRolePermission(t *testing.T) {
	if len(consoleRoles) == 0 {
		t.Fatal("no console roles")
	}
	if err := registerConsoleRoleScopes(); err != nil {
		t.Fatal(err)
	}
	classes := authz.ScopeClasses()
	for _, r := range consoleRoles {
		for _, p := range r.Perms {
			if c, ok := classes[p]; !ok || c != authz.ScopeTenant {
				t.Errorf("console role %q permission %q: class %v registered=%v, want tenant", r.Name, p, c, ok)
			}
		}
	}
}
