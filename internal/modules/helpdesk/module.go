package helpdesk

import (
	"time"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/modules/helpdesk/api"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/module"
)

// ModuleID is the module's ID, its OpenAPI tag and its web module ID.
const ModuleID module.ID = "helpdesk"

// Module is the help-desk module. It owns helpdesk_caller_verifications, contributes the permission the
// verification routes demand, and, when the kernel services it needs are wired, the two routes and the
// request-key retention job.
type Module struct {
	deps platform.Deps
	dir  directory.Services
}

// New builds the module. Every module constructor receives the same two values (ADR-0003 rule 4).
func New(deps platform.Deps, dir directory.Services) *Module { return &Module{deps: deps, dir: dir} }

// ID implements module.Module.
func (*Module) ID() module.ID { return ModuleID }

// Requires implements module.Module: caller verification reads the directory the tenant connected, whichever kind.
func (*Module) Requires() []capability.ID { return nil }

// Register implements module.Module. With a kernel service unwired it contributes the permission and the
// tag, whose routes answer not-ready; the job is registered only over a live engine.
func (m *Module) Register(r *module.Registrar) error {
	if err := r.Permission(authz.Permission(VerifyPermission)); err != nil {
		return err
	}
	v, ok, err := newLiveVerifier(m.deps, m.dir, time.Now)
	if err != nil {
		return err
	}
	// The tag is always contributed (ADR-0013 decision 3). With the engine unwired the handlers answer
	// not-ready (503), never fake data; the retention job runs only over a live engine.
	h := Handlers{Throttle: m.deps.Throttle}
	if ok {
		h.Service = v
	}
	if err := r.API(api.Bind(h)); err != nil {
		return err
	}
	if !ok {
		return nil
	}
	job, _, err := purgeJob(m.deps.Jobs, v, purgeInterval, time.Now)
	if err != nil {
		return err
	}
	return r.Job(job)
}
