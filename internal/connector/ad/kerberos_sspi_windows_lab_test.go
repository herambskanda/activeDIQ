//go:build lab && windowslab && windows

package ad

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

// T-1020 AC1: the Windows server profile binds with SSPI as the identity the test process runs as (run it
// under the gMSA or a domain account, e.g. via a scheduled task or `psexec -u`), with no keytab and no
// password anywhere in the configuration, against dc1 enforcing LDAP signing and CBT=Always. WIN_LAB_SSPI_WHO
// names the account the process runs as (sAMAccountName, as whoami reports it); nothing is skipped.
func TestWindowsLabSSPIIntegratedBind(t *testing.T) {
	want := strings.ToLower(os.Getenv("WIN_LAB_SSPI_WHO"))
	if want == "" {
		t.Fatal("WIN_LAB_SSPI_WHO must name the account this process runs as")
	}
	k := Kerberos{Integrated: true}
	if k.Keytab.IsEmpty() == false || k.Principal != "" {
		t.Fatal("integrated identity must carry no secret material")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	s, err := Open(ctx, winKrbConfig(t, k))
	if err != nil {
		t.Fatalf("ad.Open with an integrated SSPI identity: %v", err)
	}
	defer s.Close()
	who, err := s.conn.WhoAmI(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(who.AuthzID), want) {
		t.Errorf("whoami = %q, want it to name %q", who.AuthzID, want)
	}
	r, err := s.RootDSE(ctx)
	if err != nil || !strings.EqualFold(r.DefaultNamingContext, winBase) {
		t.Errorf("rootDSE over the SSPI-bound session: %v %+v", err, r)
	}
}
