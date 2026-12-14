// Package notify is the server module for the tenant's mail settings (T-0950). It contributes the one
// Action that changes them, notify.settings.update: the allowed recipient domains and the SMTP relay.
// It owns no table (F1): it writes through settings.Store inside the runner's transaction, so the
// change, its audit event and its step-up check commit together.
//
// notify.settings.credentials.set sets the relay's SMTP AUTH user name and password (T-1002). The
// password is a secret input, sealed under the tenant data key and never returned or audited.
//
// Widening the allowed domains turns external addresses internal, and changing the relay re-points every
// outbound mail, so the Action carries StepUp and is a control-plane operation (TM-D30 SX-7).
package notify

import (
	"context"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/modules/notify/api"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ModuleID is the module's ID, its OpenAPI tag and its web module ID.
const ModuleID module.ID = "notify"

// Module is the notify module.
type Module struct{ deps platform.Deps }

// New builds the module. Every module constructor receives the same two values (ADR-0003 rule 4).
func New(deps platform.Deps, dir directory.Services) *Module {
	_ = dir
	return &Module{deps: deps}
}

// ID implements module.Module.
func (*Module) ID() module.ID { return ModuleID }

// Requires implements module.Module: settings live in activeDIQ's own store, whichever directory is connected.
func (*Module) Requires() []capability.ID { return nil }

// Register implements module.Module.
func (m *Module) Register(r *module.Registrar) error {
	// The route's x-permission (EP-6): the catalogue holds it whether or not the capability is enabled.
	if err := r.Permission(PermUpdateSettings); err != nil {
		return err
	}
	if err := r.Permission(PermReadSettings); err != nil {
		return err
	}
	a, err := UpdateSettings()
	if err != nil {
		return err
	}
	if err := r.Action(a); err != nil {
		return err
	}
	// A nil *keys.KeySource must reach the Action as a nil interface, so it refuses instead of dereferencing.
	var dek settings.DEKSource
	if m.deps.Keys != nil {
		dek = m.deps.Keys
	}
	c, err := SetCredentials(dek)
	if err != nil {
		return err
	}
	if err := r.Action(c); err != nil {
		return err
	}
	// A module built without a runner (the zero-deps catalogue pass) still registers its tag; the
	// handler then refuses every call (500) rather than run anything.
	h := &Handlers{DB: m.deps.DB, Runner: m.deps.Runner, StepUp: sessionStepUp{m.deps.StepUp}}
	return r.API(api.Bind(h))
}

// sessionStepUp adapts authn.StepUp.FreshSession (tenant + session handle) to the handler's StepUp
// port. A nil StepUp refuses, so a half-built stack cannot grant a step-up.
type sessionStepUp struct{ u *authn.StepUp }

func (s sessionStepUp) Fresh(ctx context.Context, t tenant.ID, sessionID string) (bool, error) {
	if s.u == nil {
		return false, nil
	}
	return s.u.FreshSession(ctx, t, sessionID)
}
