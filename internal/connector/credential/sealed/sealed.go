// Package sealed is the SQL-backed credential store for the sealed DM-11 kinds. Today that is kind
// entra_certificate (T-1895). It is the only code that names the directory_credentials table
// (ADR-0003 rule 6, fitness test in p8_test.go) and the only code that opens a sealed_secret.
//
// The Entra private key is generated here (DM-11.I3), sealed with keys.Seal under the tenant's active
// data key, bound to tenant, table, row, column and key_version, and stored beside its public half.
// The admin supplies only the public certificate, which must certify the generated key. The exported
// store surface returns credential.Metadata only; the unseal path is unexported and reachable only
// through Source, which hands connector code a crypto.Signer and never the bytes (DM-11.I1).
//
// Every method runs in the caller's tenant transaction (store.WithTenant): row-level security scopes the
// rows, and a replacing transaction commits the state change, replaced_at and the erased secret together.
package sealed

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/credential"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.directory_credentials", Entity: "DM-11", Kind: tablekind.Tenant, Sealed: []string{"sealed_secret"}})

// Place of the sealed key in the AEAD associated data (TM-D7).
const (
	table  = "directory_credentials"
	column = "sealed_secret"

	// rsaBits is the generated key size. Entra accepts RSA 2048 and up; the client assertion is PS256.
	rsaBits = 3072

	guardSQLState  = "AD403" // directory_credentials_guard (DM-11.I5)
	uniqueSQLState = "23505"
	fkSQLState     = "23503"
)

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// KeySource gives a tenant's data key; version 0 asks for the active one. keys.KeySource satisfies it.
type KeySource interface {
	DEK(ctx context.Context, tx store.Tx, id tenant.ID, version uint32) (keys.DEK, error)
}

// Store persists DM-11 rows of the sealed kinds.
type Store struct {
	Keys  KeySource
	Clock func() time.Time // nil: time.Now
}

func (s *Store) now() time.Time {
	if s.Clock != nil {
		return s.Clock().UTC()
	}
	return time.Now().UTC()
}

func (s *Store) ready() error {
	if s == nil || s.Keys == nil {
		return &credential.Error{Code: credential.StoreFailed, Err: errors.New("sealed: no key source wired")}
	}
	return nil
}

func fail(code string, err error) error { return &credential.Error{Code: code, Err: err} }

// dbErr maps a database failure to a typed credential error. The guard's and the constraints' messages
// are not passed on.
func dbErr(err error) error {
	switch store.SQLState(err) {
	case guardSQLState, uniqueSQLState:
		return fail(credential.Conflict, err)
	case fkSQLState:
		return fail(credential.Invalid, err)
	}
	return fail(credential.StoreFailed, err)
}

func checkID(id string) error {
	if !uuidRE.MatchString(id) {
		return fail(credential.Invalid, nil)
	}
	return nil
}

func keyContext(tid tenant.ID, id string, version uint32) keys.Context {
	return keys.Context{Tenant: tid, Table: table, Row: id, Column: column, Version: version}
}

// The one row read, as two constants: the second takes the row lock, so two replacements serialise.
const (
	selectRow = `SELECT id::text, kind, state, COALESCE(connection_id::text, ''), principal_name, app_id,
	COALESCE(public_key, ''::bytea), cert_thumbprint, not_after, replaced_at, created_at, public_cert, sealed_secret, key_version
	FROM public.directory_credentials WHERE id = $1::uuid`
	selectRowForUpdate = selectRow + ` FOR UPDATE`
)

type row struct {
	credential.Metadata
	publicCert []byte
	sealed     []byte
	version    uint32
}

// load reads one row. forUpdate takes the row lock, so two replacements of one credential serialise.
func load(ctx context.Context, tx store.Tx, id string, forUpdate bool) (row, error) {
	if err := checkID(id); err != nil {
		return row{}, err
	}
	var sc interface{ Scan(dest ...any) error }
	if forUpdate {
		sc = tx.QueryRow(ctx, selectRowForUpdate, id)
	} else {
		sc = tx.QueryRow(ctx, selectRow, id)
	}
	var (
		r                    row
		kind, state          string
		notAfter, replacedAt *time.Time
		ver                  *int32
	)
	err := sc.Scan(&r.ID, &kind, &state, &r.ConnectionID, &r.PrincipalName, &r.AppID,
		&r.PublicKey, &r.CertThumbprint, &notAfter, &replacedAt, &r.CreatedAt, &r.publicCert, &r.sealed, &ver)
	if err != nil {
		if store.IsNoRows(err) {
			return row{}, fail(credential.NotFound, nil)
		}
		return row{}, fail(credential.StoreFailed, err)
	}
	r.Kind, r.State = credential.Kind(kind), credential.State(state)
	if notAfter != nil {
		r.NotAfter = notAfter.UTC()
	}
	if replacedAt != nil {
		r.ReplacedAt = replacedAt.UTC()
	}
	if ver != nil && *ver > 0 {
		r.version = uint32(*ver)
	}
	return r, nil
}

// CreateEntra is the Step-taking write of CreateEntra: it runs in the Step's transaction (ADR-0005 rule 10).
func (s *Store) CreateEntra(ctx context.Context, st step.Step, tid tenant.ID, in EntraNew) (credential.Metadata, error) {
	if err := st.Valid(); err != nil {
		return credential.Metadata{}, err
	}
	return s.createEntra(ctx, st.Tx(), tid, in)
}

// CreateConnectorLocal inserts a connector_local reference under the given id, in the Step's
// transaction and its tenant: the keytab it stands for lives on the connector host, so the row holds no secret. It is
// born pending and unbound; the caller binds it.
func (s *Store) CreateConnectorLocal(ctx context.Context, st step.Step, id string) error {
	if err := st.Valid(); err != nil {
		return err
	}
	if err := checkID(id); err != nil {
		return err
	}
	// No tenant context leaves tenant_id NULL, which the column refuses.
	if _, err := st.Tx().Exec(ctx, `INSERT INTO public.directory_credentials (tenant_id, id, kind, state)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, 'connector_local', 'pending')`, id); err != nil {
		return dbErr(err)
	}
	return nil
}

// AttachCertificate is the Step-taking write of AttachCertificate: it runs in the Step's transaction (ADR-0005 rule 10).
func (s *Store) AttachCertificate(ctx context.Context, st step.Step, id string, certDER []byte) (credential.Metadata, error) {
	if err := st.Valid(); err != nil {
		return credential.Metadata{}, err
	}
	return s.attachCertificate(ctx, st.Tx(), id, certDER)
}

// Activate is the Step-taking write of Activate: it runs in the Step's transaction (ADR-0005 rule 10).
func (s *Store) Activate(ctx context.Context, st step.Step, id string) (credential.Metadata, error) {
	if err := st.Valid(); err != nil {
		return credential.Metadata{}, err
	}
	return s.activate(ctx, st.Tx(), id)
}

// MarkExpiring is the Step-taking write of MarkExpiring: it runs in the Step's transaction (ADR-0005 rule 10).
func (s *Store) MarkExpiring(ctx context.Context, st step.Step, id string, window time.Duration) (credential.Metadata, error) {
	if err := st.Valid(); err != nil {
		return credential.Metadata{}, err
	}
	return s.markExpiring(ctx, st.Tx(), id, window)
}

// Bind is the Step-taking write of Bind: it runs in the Step's transaction (ADR-0005 rule 10).
func (s *Store) Bind(ctx context.Context, st step.Step, id, connectionID string) (credential.Metadata, error) {
	if err := st.Valid(); err != nil {
		return credential.Metadata{}, err
	}
	return s.bind(ctx, st.Tx(), id, connectionID)
}

// Replace is the Step-taking write of Replace: it runs in the Step's transaction (ADR-0005 rule 10).
func (s *Store) Replace(ctx context.Context, st step.Step, id string, replacedAt time.Time) (credential.Metadata, error) {
	if err := st.Valid(); err != nil {
		return credential.Metadata{}, err
	}
	return s.replace(ctx, st.Tx(), id, replacedAt)
}

// Revoke is the Step-taking write of Revoke: it runs in the Step's transaction (ADR-0005 rule 10).
func (s *Store) Revoke(ctx context.Context, st step.Step, id string) (credential.Metadata, error) {
	if err := st.Valid(); err != nil {
		return credential.Metadata{}, err
	}
	return s.revoke(ctx, st.Tx(), id)
}

// Rewrap is the Step-taking write of Rewrap: it runs in the Step's transaction (ADR-0005 rule 10).
func (s *Store) Rewrap(ctx context.Context, st step.Step, tid tenant.ID, id string) (credential.Metadata, error) {
	if err := st.Valid(); err != nil {
		return credential.Metadata{}, err
	}
	return s.rewrap(ctx, st.Tx(), tid, id)
}

// Describe returns the public metadata of one credential.
func (s *Store) Describe(ctx context.Context, tx store.Tx, id string) (credential.Metadata, error) {
	r, err := load(ctx, tx, id, false)
	return r.Metadata, err
}

// EntraNew is the input of CreateEntra. Both fields are public metadata; there is no field for a private key.
type EntraNew struct {
	AppID         string // the Entra application (client) ID, canonical lower-case UUID text
	PrincipalName string // display name of the app registration
}

// createEntra generates the Entra private key (DM-11.I3), seals it under the tenant's active data key and
// stores a pending row. The returned metadata carries the public key (SPKI DER): the admin has a
// certificate issued for it and attaches that with AttachCertificate. The plaintext key is cleared
// before return on every path.
func (s *Store) createEntra(ctx context.Context, tx store.Tx, tid tenant.ID, in EntraNew) (credential.Metadata, error) {
	if err := s.ready(); err != nil {
		return credential.Metadata{}, err
	}
	if tid.IsZero() || !uuidRE.MatchString(in.AppID) || len(in.PrincipalName) > 256 {
		return credential.Metadata{}, fail(credential.Invalid, nil)
	}
	priv, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	defer clear(der)
	dek, err := s.Keys.DEK(ctx, tx, tid, 0)
	if err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	defer dek.Destroy()
	var id string
	if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	blob, err := keys.Seal(dek, keyContext(tid, id, dek.Version), der)
	if err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.directory_credentials
		(tenant_id, id, kind, state, principal_name, app_id, public_key, sealed_secret, key_version)
		VALUES ($1::uuid, $2::uuid, 'entra_certificate', 'pending', $3, $4, $5, $6, $7)`,
		tid.String(), id, in.PrincipalName, in.AppID, pub, blob, int32(dek.Version)); err != nil {
		return credential.Metadata{}, dbErr(err)
	}
	return s.Describe(ctx, tx, id)
}

// attachCertificate stores the admin-supplied public certificate (DER) on a pending Entra row. The
// certificate must certify the generated key and be unexpired; its SHA-256 thumbprint and expiry become
// public metadata. It is written once and never changes (DM-11.I5).
func (s *Store) attachCertificate(ctx context.Context, tx store.Tx, id string, certDER []byte) (credential.Metadata, error) {
	r, err := load(ctx, tx, id, true)
	if err != nil {
		return credential.Metadata{}, err
	}
	if r.Kind != credential.KindEntraCertificate || r.State != credential.StatePending || r.publicCert != nil {
		return credential.Metadata{}, fail(credential.Conflict, nil)
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return credential.Metadata{}, fail(credential.Invalid, nil)
	}
	got, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if err != nil || !bytes.Equal(got, r.PublicKey) {
		return credential.Metadata{}, fail(credential.CertMismatch, nil)
	}
	if !cert.NotAfter.After(s.now()) {
		return credential.Metadata{}, fail(credential.CertMismatch, nil)
	}
	sum := sha256.Sum256(cert.Raw)
	if _, err := tx.Exec(ctx, `UPDATE public.directory_credentials SET public_cert = $2, cert_thumbprint = $3, not_after = $4
		WHERE id = $1::uuid`, id, cert.Raw, hex.EncodeToString(sum[:]), cert.NotAfter.UTC()); err != nil {
		return credential.Metadata{}, dbErr(err)
	}
	return s.Describe(ctx, tx, id)
}

// transition moves a row between states with a compare-and-set on the previous state.
func (s *Store) transition(ctx context.Context, tx store.Tx, id string, from []credential.State, to credential.State) (credential.Metadata, error) {
	r, err := load(ctx, tx, id, true)
	if err != nil {
		return credential.Metadata{}, err
	}
	ok := false
	for _, f := range from {
		ok = ok || r.State == f
	}
	if !ok {
		return credential.Metadata{}, fail(credential.Conflict, nil)
	}
	if to == credential.StateActive && r.publicCert == nil {
		return credential.Metadata{}, fail(credential.Conflict, nil)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.directory_credentials SET state = $2 WHERE id = $1::uuid AND state = $3`,
		id, string(to), string(r.State)); err != nil {
		return credential.Metadata{}, dbErr(err)
	}
	return s.Describe(ctx, tx, id)
}

// activate moves a pending Entra row that has its certificate to active.
func (s *Store) activate(ctx context.Context, tx store.Tx, id string) (credential.Metadata, error) {
	return s.transition(ctx, tx, id, []credential.State{credential.StatePending}, credential.StateActive)
}

// markExpiring moves an active row to expiring when not_after is within window of now; any other row is
// returned unchanged.
func (s *Store) markExpiring(ctx context.Context, tx store.Tx, id string, window time.Duration) (credential.Metadata, error) {
	r, err := load(ctx, tx, id, false)
	if err != nil {
		return credential.Metadata{}, err
	}
	if r.State != credential.StateActive || r.NotAfter.IsZero() || r.NotAfter.Sub(s.now()) > window {
		return r.Metadata, nil
	}
	return s.transition(ctx, tx, id, []credential.State{credential.StateActive}, credential.StateExpiring)
}

// bind binds a credential to its one connection. The binding is written once: binding to the same
// connection again is a no-op, to another is a Conflict, and a replaced credential is never bound.
func (s *Store) bind(ctx context.Context, tx store.Tx, id, connectionID string) (credential.Metadata, error) {
	if !uuidRE.MatchString(connectionID) {
		return credential.Metadata{}, fail(credential.Invalid, nil)
	}
	r, err := load(ctx, tx, id, true)
	if err != nil {
		return credential.Metadata{}, err
	}
	switch {
	case r.ConnectionID == connectionID && r.ReplacedAt.IsZero():
		return r.Metadata, nil
	case r.ConnectionID != "" || !r.ReplacedAt.IsZero() || r.State == credential.StateRotated || r.State == credential.StateRevoked:
		return credential.Metadata{}, fail(credential.Conflict, nil)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.directory_credentials SET connection_id = $2::uuid WHERE id = $1::uuid AND connection_id IS NULL`,
		id, connectionID); err != nil {
		return credential.Metadata{}, dbErr(err)
	}
	return s.Describe(ctx, tx, id)
}

// replace is the replacing transaction's write (DM-11.I5): the row moves to rotated unless it is already
// revoked, replaced_at is written once from the connection's ordering stamp, and the sealed secret and
// its key version are erased in the same statement. A second replacement is a Conflict.
func (s *Store) replace(ctx context.Context, tx store.Tx, id string, replacedAt time.Time) (credential.Metadata, error) {
	if replacedAt.IsZero() {
		return credential.Metadata{}, fail(credential.Invalid, nil)
	}
	r, err := load(ctx, tx, id, true)
	if err != nil {
		return credential.Metadata{}, err
	}
	if !r.ReplacedAt.IsZero() || r.State == credential.StateRotated {
		return credential.Metadata{}, fail(credential.Conflict, nil)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.directory_credentials
		SET state = CASE WHEN state = 'revoked' THEN 'revoked' ELSE 'rotated' END,
		    replaced_at = $2, sealed_secret = NULL, key_version = NULL
		WHERE id = $1::uuid AND replaced_at IS NULL`, id, replacedAt.UTC()); err != nil {
		return credential.Metadata{}, dbErr(err)
	}
	return s.Describe(ctx, tx, id)
}

// revoke makes the credential unusable at once and erases its secret. Revoking a revoked row is a no-op;
// a rotated row is terminal and cannot be revoked.
func (s *Store) revoke(ctx context.Context, tx store.Tx, id string) (credential.Metadata, error) {
	r, err := load(ctx, tx, id, true)
	if err != nil {
		return credential.Metadata{}, err
	}
	switch r.State {
	case credential.StateRevoked:
		return r.Metadata, nil
	case credential.StateRotated:
		return credential.Metadata{}, fail(credential.Conflict, nil)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.directory_credentials SET state = 'revoked', sealed_secret = NULL, key_version = NULL
		WHERE id = $1::uuid`, id); err != nil {
		return credential.Metadata{}, dbErr(err)
	}
	return s.Describe(ctx, tx, id)
}

// rewrap re-seals a live row's secret under the tenant's active data key (DM-02 key rotation). The key
// itself, and so the credential's identity, is unchanged. A row already under the active version is left
// alone; a row without a secret is a Conflict.
func (s *Store) rewrap(ctx context.Context, tx store.Tx, tid tenant.ID, id string) (credential.Metadata, error) {
	if err := s.ready(); err != nil {
		return credential.Metadata{}, err
	}
	r, err := load(ctx, tx, id, true)
	if err != nil {
		return credential.Metadata{}, err
	}
	if r.sealed == nil || r.version == 0 {
		return credential.Metadata{}, fail(credential.Conflict, nil)
	}
	next, err := s.Keys.DEK(ctx, tx, tid, 0)
	if err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	defer next.Destroy()
	if next.Version == r.version {
		return r.Metadata, nil
	}
	old, err := s.Keys.DEK(ctx, tx, tid, r.version)
	if err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	defer old.Destroy()
	plain, err := keys.Open(old, keyContext(tid, id, r.version), r.sealed)
	if err != nil {
		return credential.Metadata{}, fail(credential.Integrity, nil)
	}
	defer clear(plain)
	blob, err := keys.Seal(next, keyContext(tid, id, next.Version), plain)
	if err != nil {
		return credential.Metadata{}, fail(credential.StoreFailed, err)
	}
	if _, err := tx.Exec(ctx, `UPDATE public.directory_credentials SET sealed_secret = $2, key_version = $3
		WHERE id = $1::uuid AND key_version = $4`, id, blob, int32(next.Version), int32(r.version)); err != nil {
		return credential.Metadata{}, dbErr(err)
	}
	return s.Describe(ctx, tx, id)
}

// openEntra unseals the private key of a live, bound Entra row. It is the only function in the product
// that returns Entra key material, and it is unexported: Source is its only caller. The key must match the
// stored public key and the certificate must certify it, else the row is reported as Integrity.
func (s *Store) openEntra(ctx context.Context, tx store.Tx, tid tenant.ID, connectionID, id string) (credential.EntraCertificate, error) {
	if err := s.ready(); err != nil {
		return credential.EntraCertificate{}, err
	}
	r, err := load(ctx, tx, id, false)
	if err != nil {
		return credential.EntraCertificate{}, err
	}
	if r.Kind != credential.KindEntraCertificate || !r.State.Live() || r.ConnectionID == "" || r.ConnectionID != connectionID ||
		r.sealed == nil || r.publicCert == nil {
		return credential.EntraCertificate{}, fail(credential.NotUsable, nil)
	}
	dek, err := s.Keys.DEK(ctx, tx, tid, r.version)
	if err != nil {
		return credential.EntraCertificate{}, fail(credential.StoreFailed, err)
	}
	defer dek.Destroy()
	der, err := keys.Open(dek, keyContext(tid, id, r.version), r.sealed)
	if err != nil {
		return credential.EntraCertificate{}, fail(credential.Integrity, nil)
	}
	defer clear(der)
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return credential.EntraCertificate{}, fail(credential.Integrity, nil)
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok {
		return credential.EntraCertificate{}, fail(credential.Integrity, nil)
	}
	pub, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(pub, r.PublicKey) {
		return credential.EntraCertificate{}, fail(credential.Integrity, nil)
	}
	cert, err := x509.ParseCertificate(r.publicCert)
	if err != nil {
		return credential.EntraCertificate{}, fail(credential.Integrity, nil)
	}
	if certPub, err := x509.MarshalPKIXPublicKey(cert.PublicKey); err != nil || !bytes.Equal(certPub, pub) {
		return credential.EntraCertificate{}, fail(credential.Integrity, nil)
	}
	if !cert.NotAfter.After(s.now()) {
		return credential.EntraCertificate{}, fail(credential.NotUsable, nil)
	}
	return credential.EntraCertificate{AppID: r.AppID, Cert: cert, Key: signer}, nil
}

// TenantRunner runs fn in a tenant transaction. *store.DB satisfies it.
type TenantRunner interface {
	WithTenant(ctx context.Context, id tenant.ID, fn func(ctx context.Context, tx store.Tx) error) error
}

// Source is the credential.EntraSource of the sealed kinds. It opens the tenant transaction itself, so the
// DEK is unwrapped and the key unsealed inside it and nowhere else.
type Source struct {
	DB    TenantRunner
	Store *Store
}

var _ credential.EntraSource = (*Source)(nil)

// EntraCertificate implements credential.EntraSource.
func (s *Source) EntraCertificate(ctx context.Context, t tenant.ID, connectionID, id string) (credential.EntraCertificate, error) {
	if s == nil || s.DB == nil || s.Store == nil {
		return credential.EntraCertificate{}, fail(credential.StoreFailed, errors.New("sealed: source not wired"))
	}
	if t.IsZero() || !uuidRE.MatchString(connectionID) {
		return credential.EntraCertificate{}, fail(credential.Invalid, nil)
	}
	var out credential.EntraCertificate
	err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		out, err = s.Store.openEntra(ctx, tx, t, connectionID, id)
		return err
	})
	if err != nil {
		var ce *credential.Error
		if errors.As(err, &ce) {
			return credential.EntraCertificate{}, err
		}
		return credential.EntraCertificate{}, fail(credential.StoreFailed, fmt.Errorf("sealed: %w", err))
	}
	return out, nil
}
