// Package workflow is the server module of approval workflows: the Request read API over the workflow
// stores, the approve and reject decisions, withdraw, the switch, definition drafts and publishing.
// Resubmit and retry answer 501 (writes.go).
package workflow

import (
	"crypto/rand"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/modules/workflow/alerts"
	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/closer"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/module/mailcontrib"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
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
	publish, err := publishAction(m.deps.OwnerStatus)
	if err != nil {
		return err
	}
	if err := r.Action(publish); err != nil {
		return err
	}
	drafts, err := draftActions()
	if err != nil {
		return err
	}
	for _, act := range drafts {
		if err := r.Action(act); err != nil {
			return err
		}
	}
	h := m.handlers()
	var mail alerts.Mail
	if m.deps.Audit != nil {
		deliveries, err := delivery.New(m.deps.Audit)
		if err != nil {
			return err
		}
		mail.Deliveries = deliveries
	}
	h.AlertNotice = alerts.Notice{Mail: mail, Holders: rbac.Owners{}, AdminPermission: string(AdminPermission)}
	renderer := alerts.MailRenderer{Origin: m.deps.PublicOrigin, Holders: rbac.Owners{}, AdminPermission: string(AdminPermission)}
	if m.deps.ReadScopes != nil {
		renderer.Scopes = m.deps.ReadScopes
	}
	for _, purpose := range []string{alerts.PurposeFailed, alerts.PurposeReduced, alerts.PurposeDigest} {
		if err := r.Mail(mailcontrib.Renderer{Purpose: purpose, Renderer: renderer}); err != nil {
			return err
		}
	}
	h.Status = m.deps.OwnerStatus
	if m.deps.Runner != nil {
		h.Kernel = m.deps.Runner
	}
	if err := r.API(api.Bind(h)); err != nil {
		return err
	}
	if m.deps.DB != nil {
		if err := r.ApprovalGate(NewGate(m.deps.DB, m.deps.Audit)); err != nil {
			return err
		}
	}
	return m.registerCloser(r, mail)
}

// handlers wires the API handlers to the ports the module was given; Register adds the alert notice and
// the decision ports.
func (m *Module) handlers() *Handlers {
	h := &Handlers{DB: m.deps.DB, Authz: m.deps.Authz, Audit: m.deps.Audit, Runner: m.deps.Runner}
	if m.deps.ReadScopes != nil {
		h.Scopes = m.deps.ReadScopes
	}
	if m.deps.StepUp != nil {
		h.FreshStepUp = m.deps.StepUp.FreshSession
	}
	return h
}

// registerCloser contributes the Request completion consumer (K7). Without a runner no Operation can
// end, so there is nothing to consume.
func (m *Module) registerCloser(r *module.Registrar, mail alerts.Mail) error {
	d := m.deps
	if d.DB == nil || d.Jobs == nil || d.Audit == nil || d.Runner == nil {
		return nil
	}
	job, _, err := closer.Job(d.Jobs, &closer.Consumer{DB: d.DB, Events: audit.Reader{}, Status: d.Runner, Audit: d.Audit,
		Alerts: alerts.Raiser{Holders: rbac.Owners{}, Audit: d.Audit, AdminPermission: string(AdminPermission), Mail: mail, NewID: rand.Text}})
	if err != nil {
		return err
	}
	return r.Job(job)
}
