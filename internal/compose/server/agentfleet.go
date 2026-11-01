package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/agentpolicy"
	"github.com/skenzeriq/activediq/internal/platform/agentpolicy/rotation"
	"github.com/skenzeriq/activediq/internal/platform/agentpolicy/signer"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The agentfleet composition (T-0598, ADR-0007 decisions 1 and 6, ADR-0008). One tenant DEK source
// (keys.Store.KeySource, over the boot-unlocked KEK provider) seals both the fleet CA key (fleetsql.Enroller)
// and the per-tenant policy key (signer.Signer); the keyset maintenance kind is registered on the same job
// registry the worker runs. Nothing here builds a key, a filter or SQL: it only hands the existing
// packages their ports.

// ErrNoFleetKeys is returned when the agentfleet composition is built without its dependencies.
var ErrNoFleetKeys = errors.New("server: agentfleet needs the store, the audit sink, the tenant key source and the job registry")

// tenantKeys is the one tenant DEK port, as the signer and the fleet CA each declare it.
type tenantKeys interface {
	signer.KeySource
	fleetsql.KeySource
}

// agentFleet is what the fleet listener (T-0717) and the Addc service (T-0600) are handed.
type agentFleet struct {
	// Enroller serves Fleet.Enroll. It is nil on a multi-node install: the only redeem limiter is per
	// node (fleetsql.MemoryLimiter), so a token guesser would get its budget once per node (TM-TB6-T1).
	// The listener refuses to start without one.
	Enroller *fleetsql.Enroller
	// Signer signs policy and keysets; it is the only code that opens the policy key (P8).
	Signer *signer.Signer
	// Rotation owns the daily keyset maintenance job.
	Rotation *rotation.Jobs

	db *store.DB
}

// Keyset is the first authenticated call of an addc agent after enrolment (the Addc GetKeyset RPC):
// the tenant's key is created under its DEK if it has none, the daily maintenance cadence is queued, and
// the signed keyset chain head is returned. Both are idempotent, and the key, the keyset, the audit event
// and the job commit in one tenant transaction. tid is the tenant of the verified client certificate,
// never a request field.
func (a *agentFleet) Keyset(ctx context.Context, tid tenant.ID) (agentpolicy.SignedKeyset, error) {
	var out agentpolicy.SignedKeyset
	err := a.db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		var err error
		out, err = a.Rotation.EnsureAndSchedule(ctx, tx, tid)
		return err
	})
	return out, err
}

// buildAgentFleet wires the fleet CA enroller, the policy signer and the keyset rotation job. ks is the
// tenant DEK source (keys.NewStore(kekp).KeySource()); authz and stepUp are the console's, so a token is
// issued only by a session that holds fleetsql.PermissionIssue (absent from the catalogue until the issue
// route is mounted, so it is refused until then) and passed a fresh step-up.
func buildAgentFleet(cfg config.Config, db *store.DB, sink audit.Sink, ks tenantKeys, jreg *jobs.Registry, authz apihost.Authorizer, stepUp apihost.StepUpChecker, log *slog.Logger) (*agentFleet, error) {
	if db == nil || sink == nil || ks == nil || jreg == nil || authz == nil || stepUp == nil {
		return nil, ErrNoFleetKeys
	}
	if log == nil {
		log = slog.Default()
	}
	sg := &signer.Signer{Keys: ks, Audit: sink}
	rj, err := rotation.RegisterJobs(jreg, sg, nil)
	if err != nil {
		return nil, fmt.Errorf("server: agentfleet rotation job: %w", err)
	}
	af := &agentFleet{Signer: sg, Rotation: rj, db: db}
	if cfg.Nodes > 1 {
		log.Warn("fleet enrolment is not composed: more than one node needs a shared redeem limiter, and only the per-node one exists")
		return af, nil
	}
	af.Enroller = &fleetsql.Enroller{
		Enrollment: &fleetsql.Enrollment{DB: db, Authz: authz, StepUp: stepUp, Limiter: fleetsql.NewMemoryLimiter(fleetsql.MemoryLimiterConfig{})},
		Keys:       ks,
		Alerts:     fleetAlerts{log: log},
		Audit:      sink,
		// Endpoints are set where the fleet listener's address is known (T-0717).
	}
	return af, nil
}

// fleetAlerts raises the installation alerts of the fleet CA (TM-D24 D2) to the process log at error
// level until the owner-notification channel exists. An alert names the kind, the tenant and the
// component GUID, never stored bytes.
type fleetAlerts struct{ log *slog.Logger }

func (f fleetAlerts) Raise(ctx context.Context, a fleetsql.Alert) {
	f.log.ErrorContext(ctx, "fleet installation alert", "alert", string(a.Kind), "tenant", a.Tenant.String(), "component", a.Component)
}
