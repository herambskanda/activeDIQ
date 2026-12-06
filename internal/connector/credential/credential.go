// Package credential is the connector-side port for per-tenant directory credentials (DM-11, owner
// connector/credential). This file is the Entra half: the product path that turns "the tenant of this
// job" into a Graph client that authenticates with that tenant's own certificate.
//
// The tenant comes from the job's context and from nowhere else (a job argument naming a tenant is not
// consulted). The Source below is where material is read from; the sealed SQL implementation will live in
// credential/sealed (T-1675; not built yet; DM-11.I1: only code under internal/connector unseals). Resolver is the single
// caller of graph.New in product code; the fitness tripwire in compose/fleetproof pins that.
package credential

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/connector/graph"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ID names one DM-11 row. It is a reference, never material.
type ID string

// Typed failures. They never carry key material, a thumbprint or a subject name.
var (
	// ErrNoTenant: the context carries no tenant, so no credential is chosen.
	ErrNoTenant = errors.New("credential: the job carries no tenant")
	// ErrNotFound: the tenant has no usable Entra credential with that ID. A credential of another
	// tenant is reported exactly like a missing one.
	ErrNotFound = errors.New("credential: no Entra credential for this tenant")
	// ErrMismatch: the Source returned material that does not belong to the tenant asked for.
	ErrMismatch = errors.New("credential: the source returned another tenant's material")
)

// Entra is the unsealed material of an entra_certificate credential. It is held only for the length of
// a Graph client's construction and has no String form that shows the key.
type Entra struct {
	Tenant   tenant.ID // the activeDIQ tenant that owns the row
	EntraTID string    // the customer's Entra tenant GUID
	ClientID string    // application (client) id GUID
	Cert     *x509.Certificate
	Key      crypto.Signer
}

func (Entra) String() string   { return "credential.Entra{redacted}" }
func (Entra) GoString() string { return "credential.Entra{redacted}" }

// Source reads a tenant's Entra credential. Implementations must scope the read to tid (the SQL
// implementation does so with the tenant key and RLS) and must report another tenant's row as
// ErrNotFound.
type Source interface {
	Entra(ctx context.Context, tid tenant.ID, id ID) (Entra, error)
}

// Resolver builds Graph clients from the job's tenant. Transport, when set, supplies transport settings
// only (Authority, GraphBase, HTTPClient, Logger, retry tuning); its identity fields are overwritten.
// Production leaves it nil and gets Microsoft's endpoints; tests point it at a fake.
type Resolver struct {
	Source    Source
	Transport func(tid tenant.ID) graph.Config
}

// Graph returns a Graph client for credential id of the tenant on ctx.
func (r Resolver) Graph(ctx context.Context, id ID) (*graph.Client, error) {
	cfg, err := r.Config(ctx, id)
	if err != nil {
		return nil, err
	}
	return graph.New(cfg)
}

// Config resolves the graph.Config without building the client.
func (r Resolver) Config(ctx context.Context, id ID) (graph.Config, error) {
	if r.Source == nil {
		return graph.Config{}, errors.New("credential: resolver has no source")
	}
	tid, err := tenantref.TenantFromContext(ctx)
	if err != nil || tid.IsZero() {
		return graph.Config{}, ErrNoTenant
	}
	m, err := r.Source.Entra(ctx, tid, id)
	if err != nil {
		return graph.Config{}, fmt.Errorf("credential: resolve %s: %w", id, err)
	}
	if m.Tenant != tid {
		return graph.Config{}, ErrMismatch
	}
	var cfg graph.Config
	if r.Transport != nil {
		cfg = r.Transport(tid)
	}
	cfg.TenantID, cfg.ClientID = m.EntraTID, m.ClientID
	cfg.Credential = graph.Credential{Cert: m.Cert, Key: m.Key}
	return cfg, nil
}
