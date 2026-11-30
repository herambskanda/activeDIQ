package server

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/agentpolicy"
	"github.com/skenzeriq/activediq/internal/platform/agentpolicy/rotation"
	"github.com/skenzeriq/activediq/internal/platform/agentpolicy/signer"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The agentfleet composition (T-0598, ADR-0007 decisions 1 and 6, ADR-0008): the per-tenant policy signer
// and the keyset maintenance job. The signer seals its key under the same tenant DEK source
// (keys.Store.KeySource) the console and the fleet Enroller use (T-0716, fleetenroller.go); the keyset
// maintenance kind is registered on the job registry the worker runs. Nothing here builds a key, a filter
// or SQL: it only hands the existing packages their ports.

// ErrNoAgentFleet is returned when the agentfleet composition is built without its dependencies.
var ErrNoAgentFleet = errors.New("server: agentfleet needs the store, the audit sink, the tenant key source and the job registry")

// agentFleet is what the Addc service (T-0600) is handed.
type agentFleet struct {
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

// buildAgentFleet wires the policy signer and the keyset rotation job. ks is the tenant DEK source
// (keys.NewStore(kekp).KeySource()).
func buildAgentFleet(db *store.DB, sink audit.Sink, ks signer.KeySource, jreg *jobs.Registry) (*agentFleet, error) {
	if db == nil || sink == nil || ks == nil || jreg == nil {
		return nil, ErrNoAgentFleet
	}
	sg := &signer.Signer{Keys: ks, Audit: sink}
	rj, err := rotation.RegisterJobs(jreg, sg, nil)
	if err != nil {
		return nil, fmt.Errorf("server: agentfleet rotation job: %w", err)
	}
	return &agentFleet{Signer: sg, Rotation: rj, db: db}, nil
}
