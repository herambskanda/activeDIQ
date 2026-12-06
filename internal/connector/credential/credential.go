// Package credential is the connector's view of DM-11 DirectoryCredential: the kinds and states, the
// metadata that may leave the connector (public values only), the typed errors, and EntraSource, the
// connection-bound interface the sealed store implements.
//
// Nothing here holds SQL (it lives only in credential/sealed, ADR-0003 rule 6) and nothing here can
// return secret bytes: the Entra private key is exposed only as a crypto.Signer, so a caller can sign a
// client assertion but cannot read, log or serialise the key (DM-11.I1).
//
// Resolver below is the Entra half of the connector-side port: the product path that turns "the tenant of this
// job" into a Graph client that authenticates with that tenant's own certificate.
//
// The tenant comes from the job's context and from nowhere else (a job argument naming a tenant is not
// consulted). The Source below is where material is read from; the sealed SQL implementation lives in
// credential/sealed (EntraSource; DM-11.I1: only code under internal/connector unseals). Resolver is the single
// caller of graph.New in product code; the fitness tripwire in compose/fleetproof pins that.
package credential

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/graph"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Kind is a DM-11 kind.
type Kind string

// The five DM-11 kinds. Only AD password and Entra certificate hold a sealed secret.
const (
	KindGMSA             Kind = "gmsa"
	KindKeytabRef        Kind = "keytab_ref"
	KindADPassword       Kind = "ad_password"
	KindEntraCertificate Kind = "entra_certificate"
	KindConnectorLocal   Kind = "connector_local"
)

// State is a DM-11 lifecycle state. Rotated and Revoked are terminal.
type State string

// The DM-11 lifecycle: pending (key generated, certificate not yet attached) -> active -> expiring ->
// rotated | revoked.
const (
	StatePending  State = "pending"
	StateActive   State = "active"
	StateExpiring State = "expiring"
	StateRotated  State = "rotated"
	StateRevoked  State = "revoked"
)

// Live reports whether the state is one a connection may use.
func (s State) Live() bool { return s == StateActive || s == StateExpiring }

// Metadata is everything about a credential that may leave the connector: no key material, sealed bytes
// or key version. API responses carry this type and nothing else (DM-11.I1).
type Metadata struct {
	ID             string
	Kind           Kind
	State          State
	ConnectionID   string // empty until first bound
	PrincipalName  string
	AppID          string // Entra application (client) ID
	PublicKey      []byte // SPKI DER of the activeDIQ-generated key; empty for kinds without one
	CertThumbprint string // lower-case hex SHA-256 of the certificate
	NotAfter       time.Time
	ReplacedAt     time.Time
	CreatedAt      time.Time
}

// Error codes. They are stable; API problem types key on them. An Error never carries key material,
// sealed bytes, a certificate or SQL.
const (
	NotFound     = "NotFound"     // no such credential for this tenant (another tenant's is the same)
	NotUsable    = "NotUsable"    // the credential is not in a state a connection may use
	Invalid      = "Invalid"      // an input is malformed
	CertMismatch = "CertMismatch" // the certificate does not belong to the generated key, or is not valid now
	Conflict     = "Conflict"     // the change would break DM-11.I5 (re-bind, second replacement, bad state)
	Integrity    = "Integrity"    // a sealed value did not open or does not match its public half
	StoreFailed  = "StoreFailed"  // the database or key store failed; the cause is kept for operators only
)

// Error is a failure with a stable code.
type Error struct {
	Code string
	Err  error // cause for errors.Is/As and operators; never printed
}

func (e *Error) Error() string { return "credential: " + e.Code }
func (e *Error) Unwrap() error { return e.Err }

// Code returns the stable code of err, or "" when err is not a credential error.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// EntraCertificate is a usable Entra app-only credential: the public certificate and a signer over the
// unsealed private key. It is built per use; the key is not written anywhere.
type EntraCertificate struct {
	AppID string
	Cert  *x509.Certificate
	Key   crypto.Signer
}

// EntraSource gives connector code a usable credential. The implementation unseals inside the tenant
// transaction it opens; the returned value holds the key in memory only.
type EntraSource interface {
	// EntraCertificate returns the credential for id. It fails with NotUsable unless the credential is
	// active or expiring and bound to connectionID.
	EntraCertificate(ctx context.Context, t tenant.ID, connectionID, id string) (EntraCertificate, error)
}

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
