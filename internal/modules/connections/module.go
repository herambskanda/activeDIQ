// Package connections is the server module for directory connections (blueprint §5.4, ADR-0003). It
// contributes the configuration Actions that change a connection: the Tier-0 override of
// TM-D1, the acknowledgement of a reconcile mass-delete refusal (T-1298) and the confirm, declare and remove of a HybridLink (DM-21.I2). It owns no table (F1): it writes DM-10, DM-24 and DM-25 through directory/connection's Go
// API inside its Actions' transactions.
package connections

import (
	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/modules/connections/api"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
)

// ModuleID is the module's ID, its OpenAPI tag and its web module ID.
const ModuleID module.ID = "connections"

// ReadPermission reads the connections and their health. No step-up: it is a read and carries no secret.
const ReadPermission authz.Permission = "connections.read"

// ManagePermission creates and activates a directory connection. It needs a fresh step-up: creating or
// changing a connection or its credential re-points A2 (TM section 7.4, policy.yaml stepUp).
const ManagePermission authz.Permission = "connections.manage"

// VerifyPermission starts the onboarding verification of a draft connection (spec FR-16). No step-up: the
// run writes nothing to the directory.
const VerifyPermission authz.Permission = "connections.verify"

// Module is the connections module.
type Module struct {
	deps platform.Deps
	dir  directory.Services
}

// New builds the module. Every module constructor receives the same two values (ADR-0003 rule 4).
func New(deps platform.Deps, dir directory.Services) *Module {
	return &Module{deps: deps, dir: dir}
}

// ID implements module.Module.
func (*Module) ID() module.ID { return ModuleID }

// Requires implements module.Module: the module is useful with either directory kind.
func (*Module) Requires() []capability.ID { return nil }

// Register implements module.Module.
func (m *Module) Register(r *module.Registrar) error {
	// The permission of the TM-D17 attestation route (EP-6) and, when the install configured an
	// attestation app registration, its routes (EP-2). Unconfigured, no route is registered.
	if err := r.Permission(TakeoverAttestPermission); err != nil {
		return err
	}
	h, ok, err := attestationHandlers(m.deps)
	if err != nil {
		return err
	}
	if ok {
		h.Registry, h.Lifecycle, h.Inventory = m.dir.Connection, m.dir.Lifecycle, m.dir.Inventory
		h.Runner, h.StepUp, h.Roots = m.deps.Runner, sessionStepUp{m.deps.StepUp}, m.dir.Roots
		if err := r.API(api.Bind(h)); err != nil {
			return err
		}
	}
	for _, p := range []authz.Permission{ReadPermission, ManagePermission, VerifyPermission} {
		if err := r.Permission(p); err != nil {
			return err
		}
	}
	a, err := Tier0OverrideAcknowledge(m.dir.Lifecycle)
	if err != nil {
		return err
	}
	if err := r.Action(a); err != nil {
		return err
	}
	md, err := MassDeleteAcknowledge()
	if err != nil {
		return err
	}
	if err := r.Action(md); err != nil {
		return err
	}
	rc, err := ReconfirmCorrelation(rbac.Owners{})
	if err != nil {
		return err
	}
	if err := r.Action(rc); err != nil {
		return err
	}
	links, err := HybridLinkActions()
	if err != nil {
		return err
	}
	for _, l := range links {
		if err := r.Action(l); err != nil {
			return err
		}
	}
	cr, err := CreateConnectionAction(m.dir.Credentials)
	if err != nil {
		return err
	}
	if err := r.Action(cr); err != nil {
		return err
	}
	for _, build := range []func() (operation.Action, error){UpdateManagedRootsAction, RestoreManagedRootsAction} {
		mr, err := build()
		if err != nil {
			return err
		}
		if err := r.Action(mr); err != nil {
			return err
		}
	}
	ct, err := ConnectorTokenAction()
	if err != nil {
		return err
	}
	if err := r.Action(ct); err != nil {
		return err
	}
	return nil
}
