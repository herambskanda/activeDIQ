package authz

// Test permissions are declared tenant here, as the server's catalogue does for non-platform
// permissions at boot; an unregistered permission is platform (fail closed).
func init() {
	for _, p := range []Permission{"objects.user.reset_password", "objects.user.delete", "rbac.assign", "objects.group.add_member", "connections.hybrid_link.confirm", "connections.takeover.attest", "delegation.scope.edit", "security.alerts.read", "security.alerts.ack", "x.y"} {
		if err := RegisterScopeClass(p, ScopeTenant); err != nil {
			panic(err)
		}
	}
}
