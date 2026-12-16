// Package workflow is the server module of approval workflows: the Request read API over the workflow
// stores. Its writes answer 501 until the approval engine exists.
package workflow

import (
	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// ModuleID is the module's ID, its OpenAPI tag and its web module ID.
const ModuleID module.ID = "workflow"

// AdminPermission sets the switch and reads every Request; RequestPermission asks. Built-in roles hold
// them (platform/rbac); registering them here is what lets the contract name them (EP-6).
const (
	AdminPermission   authz.Permission = "workflow.admin"
	RequestPermission authz.Permission = "workflow.request"
)

// Module is the workflow module.
type Module struct{ deps platform.Deps }

// New builds the module. Every module constructor receives the same two values (ADR-0003 rule 4).
func New(deps platform.Deps, _ directory.Services) *Module { return &Module{deps: deps} }

// ID implements module.Module.
func (*Module) ID() module.ID { return ModuleID }

// Requires implements module.Module: a Request can concern either directory kind.
func (*Module) Requires() []capability.ID { return nil }

// Register implements module.Module.
func (m *Module) Register(r *module.Registrar) error {
	for _, p := range []authz.Permission{AdminPermission, RequestPermission, rbac.WorkflowDefine} {
		if err := r.Permission(p); err != nil {
			return err
		}
	}
	h := &Handlers{DB: m.deps.DB, Authz: m.deps.Authz}
	if m.deps.ReadScopes != nil {
		h.Scopes = m.deps.ReadScopes
	}
	return r.API(api.Bind(h))
}
