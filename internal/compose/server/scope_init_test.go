package server

import (
	"os"

	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// Tests that evaluate permissions without booting declare them tenant, as registerScopeClasses does at
// boot; an unregistered permission is platform and denied.
func init() {
	if os.Getenv("DIQ_T2530_UNMASKED") != "" {
		return // T-2530: the child process of consolerole_scope_test.go runs with the CLI path's empty registry
	}
	for _, r := range rbac.BuiltInRoles() {
		authztest.Tenant(r.Permissions...)
	}
	authztest.Tenant("authz.role.create", "authz.x", "connections.correlation.reconfirm", "connections.x", "delegation.x", "directory.read", "inventory.tier0_designation.manage", "inventory.tier0_x", "inventory.user.read", "objects.group.add_member", "objects.user.delete", "objects.user.disable", "objects.user.enable", "objects.user.move", "objects.user.rename_logon", "objects.user.reset_password", "objects.user.unlock", "operation.approve", "rbac.assign", "rbac.assignment.grant", "rbac.role.manage", "rbac.x", "reports.export", "reports.run", "scope.x", "tenant.x", "x.y", "a.b")
}
