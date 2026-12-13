package server

import (
	"fmt"
	"slices"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	auditread "github.com/skenzeriq/activediq/internal/platform/audit/read"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/notify/syslog"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
)

// kernelPermissions are the permissions that exist outside any module: every permission a built-in
// role holds plus the platform packages' own operation permissions. Module permissions arrive through
// Registrar.Permission (EP-6), so the catalogue cannot drift from the code that checks them.
func kernelPermissions() []string {
	// uiprefs.self is named by the T-2081 contract before its module exists. T-2082 registers it from
	// internal/modules/uiprefs and grants it to every built-in role; delete it here in that change.
	// BitLockerKeyRead gates the BitLocker key-ID search kind (ADR-0011 rule 9). No built-in role holds it: it
	// is granted by name, so directory.read never admits a key ID.
	// rbac.WorkflowDefine is in no built-in role. The workflow module registers it (S1); delete it here in that change.
	set := []string{syslog.ManagePermission, syslog.ReadPermission, auditread.Permission, "uiprefs.self", searchkey.BitLockerKeyRead, string(rbac.WorkflowDefine)}
	for _, r := range rbac.BuiltInRoles() {
		for _, p := range r.Permissions {
			set = append(set, string(p))
		}
	}
	// Every module's Action and registered permissions exist whether or not its capability is enabled
	// on this install: the contract names them in x-permission on every install (ADR-0004 rule 14).
	declared, err := module.DeclaredPermissions(generatedModules(platform.Deps{}, directory.Services{}))
	if err != nil {
		panic(err) // a module that cannot register against zero deps also fails TestM14 and Boot
	}
	set = append(set, declared...)
	slices.Sort(set)
	return slices.Compact(set)
}

// permissionCatalogue is the one set of permissions that exist: the kernel's plus every permission
// the booted modules registered. apihost.Build refuses an operation whose x-permission is not in it,
// and the API's RBAC port denies a permission that is not in it, so neither a typo in the contract
// nor a request for an unlisted permission is served.
func permissionCatalogue(c *module.Contributions) apihost.Permissions {
	set := kernelPermissions()
	for _, p := range c.Permissions() {
		set = append(set, string(p))
	}
	slices.Sort(set)
	return apihost.Permissions(slices.Compact(set))
}

// registerScopeClasses declares the scope class of every catalogued permission (ADR-0009 §1). An
// Action's descriptor is the single source for its permission's class; every other catalogued
// permission (reads, kernel operations) is tenant by construction, because a platform permission is
// only ever an Action's. Anything left unregistered stays platform (fail closed). It runs once at boot,
// and this file plus operation.NewRegistry are the only callers of authz.RegisterScopeClass.
func registerScopeClasses(c *module.Contributions, cat apihost.Permissions) error {
	for _, a := range c.Actions() {
		d := a.Describe()
		if !d.ScopeClass.Valid() {
			return fmt.Errorf("server: action %q declares no scope class", d.ID)
		}
		if err := authz.RegisterScopeClass(d.Permission, d.ScopeClass); err != nil {
			return fmt.Errorf("server: action %q: %w", d.ID, err)
		}
	}
	declared := authz.ScopeClasses()
	for _, p := range cat {
		if _, ok := declared[authz.Permission(p)]; ok {
			continue
		}
		if err := authz.RegisterScopeClass(authz.Permission(p), authz.ScopeTenant); err != nil {
			return err
		}
	}
	return nil
}

// checkCatalogue fails when a role grants or a module declares an empty permission name: a boot
// error beats a catalogue with a hole in it.
func checkCatalogue(c apihost.Permissions) error {
	if len(c) == 0 {
		return fmt.Errorf("server: permission catalogue is empty")
	}
	if c.Has("") {
		return fmt.Errorf("server: permission catalogue holds an empty permission name")
	}
	return nil
}

// registerConsoleRoleScopes declares the scope class of the permissions the install-time console roles
// carry, for the `account init-local` process, which does not run the boot-time registerScopeClasses.
// Both are reads/run permissions, tenant by construction (see registerScopeClasses); unregistered they
// would read as platform-only and CreateRole would refuse the role (ErrInvalidGrant). Declaring the same
// class again is a no-op.
func registerConsoleRoleScopes() error {
	for _, r := range consoleRoles {
		for _, p := range r.Perms {
			if err := authz.RegisterScopeClass(p, authz.ScopeTenant); err != nil {
				return err
			}
		}
	}
	return nil
}
