// Package credential is the connector's view of DM-11 DirectoryCredential: the kinds and states, the
// metadata that may leave the connector (public values only), the typed errors, and Source, the one
// interface through which connector code obtains a usable credential.
//
// Nothing here holds SQL (it lives only in credential/sealed, ADR-0003 rule 6) and nothing here can
// return secret bytes: the Entra private key is exposed only as a crypto.Signer, so a caller can sign a
// client assertion but cannot read, log or serialise the key (DM-11.I1).
package credential

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"time"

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

// Source gives connector code a usable credential. The implementation unseals inside the tenant
// transaction it opens; the returned value holds the key in memory only.
type Source interface {
	// EntraCertificate returns the credential for id. It fails with NotUsable unless the credential is
	// active or expiring and bound to connectionID.
	EntraCertificate(ctx context.Context, t tenant.ID, connectionID, id string) (EntraCertificate, error)
}
