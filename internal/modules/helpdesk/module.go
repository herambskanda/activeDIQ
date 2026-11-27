package helpdesk

import (
	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/module"
)

// ModuleID is the module's ID, its OpenAPI tag and its web module ID.
const ModuleID module.ID = "helpdesk"

// Module is the help-desk module. It owns helpdesk_caller_verifications and contributes the permission the
// verification routes demand. The routes themselves are bound by the composition root once the port adapters
// (destinations, authorizer, sender, MAC key) exist; none is registered with a fake service meanwhile.
type Module struct{}

// New builds the module. Every module constructor receives the same two values (ADR-0003 rule 4).
func New(deps platform.Deps, dir directory.Services) *Module {
	_, _ = deps, dir
	return &Module{}
}

// ID implements module.Module.
func (*Module) ID() module.ID { return ModuleID }

// Requires implements module.Module: caller verification reads the directory the tenant connected, whichever kind.
func (*Module) Requires() []capability.ID { return nil }

// Register implements module.Module.
func (*Module) Register(r *module.Registrar) error {
	return r.Permission(authz.Permission(VerifyPermission))
}
