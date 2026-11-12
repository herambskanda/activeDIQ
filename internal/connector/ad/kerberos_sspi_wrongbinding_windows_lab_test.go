//go:build lab && windowslab && windows

package ad

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"testing"

	krb5gssapi "github.com/go-krb5/krb5/gssapi"
	"github.com/go-ldap/ldap/v3"

	"github.com/skenzeriq/activediq/internal/connector/ad/gssapi"
	"github.com/skenzeriq/activediq/internal/connector/ad/sspi"
)

// T-1665: the SSPI twin of TestWindowsLabKerberosWrongChannelBindingRejected. With dc1 enforcing signing and
// CBT=Always, an SSPI context bound to the hash of a certificate the DC did not present is refused (ldap 49,
// logged as event 3039), while the DC's own certificate binds with the same process identity. Run under the
// gMSA like TestWindowsLabSSPIIntegratedBind; the control comes first so the failure is the DC's CBT check.
func TestWindowsLabSSPIWrongChannelBindingRejected(t *testing.T) {
	k := Kerberos{Integrated: true}
	sspiBind := func(cb *krb5gssapi.ChannelBinding) error {
		conn, own := winDialBound(t, k)
		if cb == nil {
			cb = own
		}
		cbs, err := sspi.SecChannelBindings(cb)
		if err != nil {
			t.Fatal(err)
		}
		c, err := sspi.New(cbs)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return conn.GSSAPIBind(c, "ldap/"+winTLSName(), "")
	}
	if err := sspiBind(nil); err != nil {
		t.Fatalf("control (the DC's own certificate) failed, the wrong-binding result below proves nothing: %v", err)
	}

	caPEM, err := os.ReadFile(labFile(os.Getenv("WIN_LAB_CA"), ".win-lab-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(caPEM)
	if blk == nil {
		t.Fatal("bad lab CA")
	}
	other, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := gssapi.ChannelBindingFromCert(other)
	if err != nil {
		t.Fatal(err)
	}
	err = sspiBind(wrong)
	if err == nil {
		t.Fatal("DC accepted an SSPI bind with the wrong channel binding")
	}
	if !ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
		t.Errorf("want ldap result 49 (invalid credentials), got: %v", err)
	}
}
