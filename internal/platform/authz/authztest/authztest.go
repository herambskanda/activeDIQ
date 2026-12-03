// Package authztest is the test kit for code that consumes authz.ReadScope. ReadScope is opaque on
// purpose (the zero value grants nothing, no field is exported); tests in other packages build one
// here. Production code must never import this package.
package authztest

import "github.com/skenzeriq/activediq/internal/platform/authz"

// ReadScope builds a scope with no token layer and no reasons from the given grants. With no
// grants it is the empty scope.
func ReadScope(grants ...authz.ScopeGrant) authz.ReadScope {
	return authz.NewReadScope(grants, nil, nil, nil, "test scope")
}

// ReadScopeWithToken is ReadScope with a token layer AND-ed with the grants.
func ReadScopeWithToken(token authz.TokenLayer, grants ...authz.ScopeGrant) authz.ReadScope {
	return authz.NewReadScope(grants, &token, nil, nil, "test scope")
}

// ReadScopeWithPolicy is ReadScope with an automation policy layer AND-ed with the grants.
func ReadScopeWithPolicy(policy authz.PolicyLayer, grants ...authz.ScopeGrant) authz.ReadScope {
	return authz.NewReadScope(grants, nil, &policy, nil, "test scope")
}

// ReadScopeWith is ReadScope with every optional layer given, nil for none, for tests that build a
// scope from a generator.
func ReadScopeWith(grants []authz.ScopeGrant, token *authz.TokenLayer, policy *authz.PolicyLayer) authz.ReadScope {
	return authz.NewReadScope(grants, token, policy, nil, "test scope")
}

// ReadScopeWithReasons is ReadScope carrying scope reasons, for testing how a consumer reports them.
func ReadScopeWithReasons(reasons []authz.ScopeReason, grants ...authz.ScopeGrant) authz.ReadScope {
	return authz.NewReadScope(grants, nil, nil, reasons, "test scope")
}

// ReadScopeFor is a scope produced for perm, as the rbac producer does. tenantWide says the principal
// holds perm with a tenant root.
func ReadScopeFor(perm authz.Permission, tenantWide bool, grants ...authz.ScopeGrant) authz.ReadScope {
	return authz.NewReadScope(grants, nil, nil, nil, "test scope").Granting(perm, tenantWide)
}

// Tenant declares each permission tenant-class, as the server's catalogue does at boot (ADR-0009 §1);
// an unregistered permission is platform and denied. It panics on a conflicting declaration so a
// test cannot silently turn a platform permission into a tenant one.
func Tenant(perms ...authz.Permission) {
	for _, p := range perms {
		if err := authz.RegisterScopeClass(p, authz.ScopeTenant); err != nil {
			panic(err)
		}
	}
}
