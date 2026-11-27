package inventory_test

import "github.com/skenzeriq/activediq/internal/platform/authz/authztest"

// Tests that evaluate permissions without booting declare them tenant, as the server's catalogue does
// at boot; an unregistered permission is platform and denied (ADR-0009 §1).
func init() {
	authztest.Tenant("objects.user.reset_password", "objects.user.disable", "objects.group.add_member", "reports.run", "inventory.user.read", "directory.read", "rbac.assign", "authz.grant", "delegation.scope.edit", "connections.takeover.attest", "connections.correlation.reconfirm", "tenant.settings.edit", "inventory.tier0_designation.manage")
}
