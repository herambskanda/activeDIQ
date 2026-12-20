package rbac

import (
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
)

// Tests that evaluate permissions without booting declare them tenant, as the server's catalogue does
// at boot; an unregistered permission is platform and denied (ADR-0009 §1).
func init() {
	for _, r := range BuiltInRoles() {
		authztest.Tenant(r.Permissions...)
	}
	authztest.Tenant("authz.role.create", "authz.x", "connections.correlation.reconfirm", "connections.x", "delegation.x", "directory.read", "inventory.tier0_designation.manage", "inventory.tier0_x", "inventory.user.read", "objects.group.add_member", "objects.user.delete", "objects.user.disable", "objects.user.enable", "objects.user.move", "objects.user.rename_logon", "objects.user.reset_password", "objects.user.unlock", "operation.approve", "rbac.assign", "rbac.assignment.grant", "rbac.role.manage", "rbac.x", "reports.export", "reports.run", "scope.x", "tenant.x", "x.y", "a.b", "compliance.hold.set", "compliance.hold.release", WorkflowDefine)
}
