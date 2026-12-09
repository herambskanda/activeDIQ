//go:build lab

package ad

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/go-krb5/krb5/keytab"

	"github.com/skenzeriq/activediq/internal/platform/secret"
)

// M2a-F1 S1: the Samba lab's answer to a keytab the KDC refuses, through the real Open. Each case
// states the KRB-ERROR code the pinned go-krb5 surfaces and the class the connector gives it.
// Only the numeric code is logged: the library's text carries the principal and realm.
func openWithKeytab(t *testing.T, mutate func(*keytab.Keytab, *Kerberos)) error {
	t.Helper()
	cfg, k, _, _ := krbConfig(t)
	kt := keytab.New()
	var uerr error
	k.Keytab.Expose(func(b []byte) { uerr = kt.Unmarshal(b) })
	if uerr != nil {
		t.Fatal(uerr)
	}
	mutate(kt, &k)
	raw, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	k.Keytab = secret.FromBytes(raw)
	cfg.Kerberos = &k
	cfg.Timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := Open(ctx, cfg)
	if err == nil {
		s.Close()
	}
	return err
}

func logCase(t *testing.T, err error) {
	t.Helper()
	var detail string
	var ae *Error
	if errors.As(err, &ae) {
		detail = ae.Detail // fixed, value-free text: at most a numeric KDC code
	}
	t.Logf("ad_code=%s detail=%q refused=%v unclassified=%v", CodeOf(err), detail, CredentialRefused(err), CredentialUnclassified(err))
}

func TestLabKeytabWrongKeyIsRefused(t *testing.T) {
	err := openWithKeytab(t, func(kt *keytab.Keytab, _ *Kerberos) {
		for i := range kt.Entries {
			for j := range kt.Entries[i].Key.KeyValue {
				kt.Entries[i].Key.KeyValue[j] ^= 0xA5
			}
		}
	})
	logCase(t, err)
	if err == nil || !CredentialRefused(err) {
		t.Fatalf("a wrong key must be a refusal: refused=%v", CredentialRefused(err))
	}
}

func TestLabKeytabUnknownPrincipalIsRefused(t *testing.T) {
	err := openWithKeytab(t, func(kt *keytab.Keytab, k *Kerberos) {
		k.Principal = "no-such-principal-m2a"
		for i := range kt.Entries {
			kt.Entries[i].Principal.Components = []string{k.Principal}
		}
	})
	logCase(t, err)
	if err == nil || !CredentialRefused(err) {
		t.Fatalf("an unknown principal must be a refusal: refused=%v", CredentialRefused(err))
	}
}

// The Samba KDC accepts the pre-authentication (the key is right) and encrypts the AS-REP under the
// kvno it holds. A keytab entry with another kvno cannot open it: go-krb5 fails with no KDC code, and
// the connector must call that transient, never a latch (rotation or replication lag looks the same).
func TestLabKeytabWrongKvnoIsTransient(t *testing.T) {
	err := openWithKeytab(t, func(kt *keytab.Keytab, _ *Kerberos) {
		for i := range kt.Entries {
			kt.Entries[i].KVNO8 = 77
			kt.Entries[i].KVNO = 77
		}
	})
	logCase(t, err)
	if err == nil || CredentialRefused(err) || CredentialUnclassified(err) {
		t.Fatalf("a keytab that cannot open the AS-REP must be transient: %v", err)
	}
}

func TestLabKDCDownIsNeitherRefusedNorUnclassified(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := ln.Addr().String()
	ln.Close()
	oerr := openWithKeytab(t, func(_ *keytab.Keytab, k *Kerberos) { k.KDCs = []string{dead} })
	logCase(t, oerr)
	if oerr == nil || CredentialRefused(oerr) || CredentialUnclassified(oerr) {
		t.Fatalf("a down KDC must fail as neither refused nor unclassified: %v", oerr)
	}
}
