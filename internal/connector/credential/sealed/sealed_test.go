package sealed_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/credential"
	"github.com/skenzeriq/activediq/internal/connector/credential/sealed"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func TestMain(m *testing.M) { storetest.Main(m) }

const appID = "0f1e2d3c-4b5a-4968-8776-655443322110"

// keySource is a tenant key source with rotatable versions.
type keySource struct {
	mu     sync.Mutex
	active uint32
	keys   map[uint32][]byte
}

func newKeySource() *keySource {
	k := &keySource{active: 1, keys: map[uint32][]byte{}}
	k.rotate()
	k.active = 1
	return k
}

func (k *keySource) rotate() {
	k.mu.Lock()
	defer k.mu.Unlock()
	v := uint32(len(k.keys) + 1)
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	k.keys[v] = b
	k.active = v
}

func (k *keySource) DEK(_ context.Context, _ store.Tx, _ tenant.ID, version uint32) (keys.DEK, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if version == 0 {
		version = k.active
	}
	b, ok := k.keys[version]
	if !ok {
		return keys.DEK{}, &keys.Error{Code: keys.KeyNotFound}
	}
	return keys.DEKFromBytes(version, append([]byte(nil), b...))
}

type env struct {
	db   *store.DB
	d    *storetest.Database
	a, b tenant.ID
	ks   *keySource
	st   *sealed.Store
	src  *sealed.Source
	now  time.Time
}

func setup(t *testing.T, s *storetest.Server) *env {
	t.Helper()
	d := s.NewDatabase(t)
	d.Migrate(t)
	if err := d.ExecOwner(context.Background(), `ALTER TABLE public.directory_credentials NO FORCE ROW LEVEL SECURITY`); err != nil {
		t.Fatal(err)
	}
	a := tenanttest.Seed(t, d.ExecOwner, "A")
	b := tenanttest.Seed(t, d.ExecOwner, "B")
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	e := &env{db: db, d: d, a: a, b: b, ks: newKeySource(), now: time.Now().UTC()}
	e.st = &sealed.Store{Keys: e.ks, Clock: func() time.Time { return e.now }}
	e.src = &sealed.Source{DB: db, Store: e.st}
	return e
}

func (e *env) tx(t *testing.T, tid tenant.ID, f func(ctx context.Context, tx store.Tx) error) error {
	t.Helper()
	return e.db.WithTenant(context.Background(), tid, f)
}

func (e *env) connection(t *testing.T, tid tenant.ID) string {
	t.Helper()
	var id string
	if err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO public.connections (tenant_id, kind, display_name, credential_id)
			VALUES ($1::uuid, 'entra_tenant', 'm365', gen_random_uuid()) RETURNING id::text`, tid.String()).Scan(&id)
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

// certFor issues a certificate for the generated public key from a throw-away CA.
func certFor(t *testing.T, spki []byte, notAfter time.Time) []byte {
	t.Helper()
	pub, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &ca.PublicKey, ca)
	caCert, _ := x509.ParseCertificate(caDER)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "activeDIQ entra"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, ca)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// active creates, certifies, activates and binds an Entra credential; it returns its ID and connection.
func (e *env) active(t *testing.T, tid tenant.ID, conn string) string {
	t.Helper()
	var id string
	if err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) error {
		m, err := e.st.CreateEntraTx(ctx, tx, tid, sealed.EntraNew{AppID: appID, PrincipalName: "activeDIQ"})
		if err != nil {
			return err
		}
		id = m.ID
		if _, err = e.st.AttachCertificateTx(ctx, tx, id, certFor(t, m.PublicKey, e.now.Add(90*24*time.Hour))); err != nil {
			return err
		}
		if _, err = e.st.ActivateTx(ctx, tx, id); err != nil {
			return err
		}
		_, err = e.st.BindTx(ctx, tx, id, conn)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	if credential.Code(err) != code {
		t.Fatalf("error = %v (code %q), want code %q", err, credential.Code(err), code)
	}
}

// ownerExec runs one fixture statement as the owner role and returns the first column of the first row,
// if any. setup lifts FORCE ROW LEVEL SECURITY for the owner (the runtime role stays under it).
func ownerExec(t *testing.T, e *env, sql string, args ...any) (string, error) {
	t.Helper()
	ctx := context.Background()
	c, err := e.d.Owner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var out string
	err = c.QueryRow(ctx, sql, args...).Scan(&out)
	if err != nil && store.IsNoRows(err) {
		return "", nil
	}
	return out, err
}

func ownerRow(t *testing.T, e *env, id, col string) string {
	t.Helper()
	// col is a fixed fixture expression, never input.
	out, err := ownerExec(t, e, `SELECT `+col+` FROM public.directory_credentials WHERE id = $1::uuid`, id)
	if err != nil || out == "" {
		t.Fatalf("owner read %s: %q %v", col, out, err)
	}
	return out
}

func TestLifecycleSealsGeneratedKeyAndUnsealsForTheConnector(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		conn := e.connection(t, e.a)
		var id string
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			m, err := e.st.CreateEntraTx(ctx, tx, e.a, sealed.EntraNew{AppID: appID, PrincipalName: "activeDIQ"})
			if err != nil {
				return err
			}
			id = m.ID
			if m.State != credential.StatePending || m.Kind != credential.KindEntraCertificate || len(m.PublicKey) == 0 || m.CertThumbprint != "" {
				t.Errorf("pending metadata = %+v", m)
			}
			// A pending credential has no certificate yet and is not usable.
			if _, err := e.st.ActivateTx(ctx, tx, id); credential.Code(err) != credential.Conflict {
				t.Errorf("Activate without a certificate = %v", err)
			}
			der := certFor(t, m.PublicKey, e.now.Add(90*24*time.Hour))
			m, err = e.st.AttachCertificateTx(ctx, tx, id, der)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(der)
			if len(m.CertThumbprint) != 64 || m.NotAfter.IsZero() || m.State != credential.StatePending {
				t.Errorf("certified metadata = %+v", m)
			}
			_ = sum
			if _, err := e.st.AttachCertificateTx(ctx, tx, id, der); credential.Code(err) != credential.Conflict {
				t.Errorf("second AttachCertificate = %v", err)
			}
			if _, err = e.st.ActivateTx(ctx, tx, id); err != nil {
				return err
			}
			_, err = e.st.BindTx(ctx, tx, id, conn)
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// The secret is a sealed blob under key version 1, not a PKCS#8 key.
		if v := ownerRow(t, e, id, "key_version::text"); v != "1" {
			t.Errorf("key_version = %s", v)
		}
		if n := ownerRow(t, e, id, "(position('\\x3082'::bytea in sealed_secret) = 1)::text"); n != "false" {
			t.Errorf("sealed_secret starts like DER: it is not sealed")
		}

		got, err := e.src.EntraCertificate(context.Background(), e.a, conn, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.AppID != appID || got.Cert == nil {
			t.Fatalf("credential = %+v", got)
		}
		digest := sha256.Sum256([]byte("assertion"))
		sig, err := got.Key.Sign(rand.Reader, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256})
		if err != nil {
			t.Fatal(err)
		}
		if err := rsa.VerifyPSS(got.Cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], sig, nil); err != nil {
			t.Fatalf("the unsealed key does not match the certificate: %v", err)
		}

		// Wrong connection, wrong tenant: not usable / not found.
		_, err = e.src.EntraCertificate(context.Background(), e.a, e.connection(t, e.a), id)
		wantCode(t, err, credential.NotUsable)
		_, err = e.src.EntraCertificate(context.Background(), e.b, conn, id)
		wantCode(t, err, credential.NotFound)
	})
}

func TestCertificateMustCertifyTheGeneratedKeyAndBeUnexpired(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		other, _ := rsa.GenerateKey(rand.Reader, 2048)
		otherSPKI, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
		err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			m, err := e.st.CreateEntraTx(ctx, tx, e.a, sealed.EntraNew{AppID: appID})
			if err != nil {
				return err
			}
			if _, err := e.st.AttachCertificateTx(ctx, tx, m.ID, certFor(t, otherSPKI, e.now.Add(time.Hour))); credential.Code(err) != credential.CertMismatch {
				t.Errorf("certificate of another key = %v", err)
			}
			if _, err := e.st.AttachCertificateTx(ctx, tx, m.ID, certFor(t, m.PublicKey, e.now.Add(-time.Minute))); credential.Code(err) != credential.CertMismatch {
				t.Errorf("expired certificate = %v", err)
			}
			if _, err := e.st.AttachCertificateTx(ctx, tx, m.ID, []byte("not a certificate")); credential.Code(err) != credential.Invalid {
				t.Errorf("garbage certificate = %v", err)
			}
			if _, err := e.st.CreateEntraTx(ctx, tx, e.a, sealed.EntraNew{AppID: "not-a-guid"}); credential.Code(err) != credential.Invalid {
				t.Errorf("bad app id = %v", err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}

func TestReplacementIsOneWayAndErasesTheSecret(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		conn := e.connection(t, e.a)
		old := e.active(t, e.a, conn)
		stamp := e.now.Add(time.Minute)

		// A second live credential cannot bind to the same connection.
		err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			m, err := e.st.CreateEntraTx(ctx, tx, e.a, sealed.EntraNew{AppID: appID})
			if err != nil {
				return err
			}
			_, err = e.st.BindTx(ctx, tx, m.ID, conn)
			return err
		})
		wantCode(t, err, credential.Conflict)

		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			m, err := e.st.ReplaceTx(ctx, tx, old, stamp)
			if err != nil {
				return err
			}
			if m.State != credential.StateRotated || !m.ReplacedAt.Equal(stamp.Truncate(time.Microsecond)) {
				t.Errorf("replaced metadata = %+v", m)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got := ownerRow(t, e, old, "(sealed_secret IS NULL AND key_version IS NULL)::text"); got != "true" {
			t.Errorf("the rotated row kept its sealed secret")
		}
		// replaced_at is written once; the row is terminal and not usable.
		err = e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := e.st.ReplaceTx(ctx, tx, old, stamp.Add(time.Hour))
			return err
		})
		wantCode(t, err, credential.Conflict)
		err = e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := e.st.RevokeTx(ctx, tx, old)
			return err
		})
		wantCode(t, err, credential.Conflict)
		_, err = e.src.EntraCertificate(context.Background(), e.a, conn, old)
		wantCode(t, err, credential.NotUsable)

		// The metadata row still resolves (evidence keeps naming it).
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			m, err := e.st.Describe(ctx, tx, old)
			if err == nil && m.ConnectionID != conn {
				t.Errorf("connection = %q", m.ConnectionID)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// The database refuses what the Go code would not write: the runtime role has no DELETE, and the
		// guard refuses identity edits, a re-bind and a revival.
		for name, stmt := range map[string]string{
			"app id":   `UPDATE public.directory_credentials SET app_id = '` + "11111111-1111-4111-8111-111111111111" + `' WHERE id = '` + old + `'`,
			"revive":   `UPDATE public.directory_credentials SET state = 'active', replaced_at = NULL WHERE id = '` + old + `'`,
			"rebind":   `UPDATE public.directory_credentials SET connection_id = '` + e.connection(t, e.a) + `' WHERE id = '` + old + `'`,
			"replaced": `UPDATE public.directory_credentials SET replaced_at = now() WHERE id = '` + old + `'`,
		} {
			if _, err := ownerExec(t, e, stmt+` RETURNING 1`); err == nil {
				t.Errorf("%s: the owner's statement was accepted", name)
			}
		}
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `DELETE FROM public.directory_credentials WHERE id = $1::uuid`, old)
			return err
		}); err == nil {
			t.Error("the runtime role deleted a credential")
		}
	})
}

func TestRevokeErasesAndAReplacementStillStampsOnce(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		conn := e.connection(t, e.a)
		id := e.active(t, e.a, conn)
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			m, err := e.st.RevokeTx(ctx, tx, id)
			if err != nil || m.State != credential.StateRevoked {
				t.Errorf("Revoke = %+v, %v", m, err)
			}
			if _, err := e.st.RevokeTx(ctx, tx, id); err != nil {
				t.Errorf("second Revoke = %v", err)
			}
			m, err = e.st.ReplaceTx(ctx, tx, id, e.now)
			if err != nil || m.State != credential.StateRevoked || m.ReplacedAt.IsZero() {
				t.Errorf("Replace of a revoked row = %+v, %v (it stays revoked and is stamped)", m, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got := ownerRow(t, e, id, "(sealed_secret IS NULL)::text"); got != "true" {
			t.Error("a revoked row kept its sealed secret")
		}
		_, err := e.src.EntraCertificate(context.Background(), e.a, conn, id)
		wantCode(t, err, credential.NotUsable)
	})
}

func TestRewrapMovesTheSecretToTheNewKeyVersionWithoutChangingTheKey(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		conn := e.connection(t, e.a)
		id := e.active(t, e.a, conn)
		before, err := e.src.EntraCertificate(context.Background(), e.a, conn, id)
		if err != nil {
			t.Fatal(err)
		}
		e.ks.rotate()
		// Retired versions still open (decrypt-only), so the old blob works until it is re-wrapped.
		if _, err := e.src.EntraCertificate(context.Background(), e.a, conn, id); err != nil {
			t.Fatalf("unseal under the old version after rotation: %v", err)
		}
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			_, err := e.st.RewrapTx(ctx, tx, e.a, id)
			if err != nil {
				return err
			}
			_, err = e.st.RewrapTx(ctx, tx, e.a, id) // already current: no-op
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if v := ownerRow(t, e, id, "key_version::text"); v != "2" {
			t.Errorf("key_version = %s, want 2", v)
		}
		after, err := e.src.EntraCertificate(context.Background(), e.a, conn, id)
		if err != nil {
			t.Fatal(err)
		}
		if !before.Key.(*rsa.PrivateKey).Equal(after.Key) {
			t.Error("re-wrapping changed the key")
		}
		// With the old version gone the row still opens: it no longer depends on it.
		delete(e.ks.keys, 1)
		if _, err := e.src.EntraCertificate(context.Background(), e.a, conn, id); err != nil {
			t.Fatalf("unseal after the old key was dropped: %v", err)
		}
	})
}

func TestASealedBlobMovedToAnotherRowDoesNotOpen(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		c1, c2 := e.connection(t, e.a), e.connection(t, e.a)
		id1, id2 := e.active(t, e.a, c1), e.active(t, e.a, c2)
		if got, err := ownerExec(t, e, `UPDATE public.directory_credentials d SET sealed_secret = s.sealed_secret, key_version = s.key_version
			FROM public.directory_credentials s WHERE d.id = $1::uuid AND s.id = $2::uuid RETURNING 1`, id2, id1); err != nil || got != "1" {
			t.Fatalf("fixture update: %q %v", got, err)
		}
		_, err := e.src.EntraCertificate(context.Background(), e.a, c2, id2)
		wantCode(t, err, credential.Integrity)
	})
}

func TestTenantIsolation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		id := e.active(t, e.a, e.connection(t, e.a))
		err := e.tx(t, e.b, func(ctx context.Context, tx store.Tx) error {
			_, err := e.st.Describe(ctx, tx, id)
			return err
		})
		wantCode(t, err, credential.NotFound)
	})
}
