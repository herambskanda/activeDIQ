//go:build lab && windowslab

package server

// T-1243 acceptance 2: the FullCycle oracle (fullcycle_lab_test.go) against the real Windows DC
// (`make windows-lab-up`, the keytab from `gssapi-lab keytab`; the server binds as the shipping connector does,
// GSSAPI + channel binding). The lab must carry the OU=GroupOracle seed (a >1500-member group). Nothing is
// skipped when the lab, the keytab or the seed is missing: the run fails and says what to do. Not runnable on
// Samba-only CI; it is recorded as PENDING there by the absence of the windowslab tag (ad-lab.md §6).

import (
	"bufio"
	"context"
	"crypto/x509"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func TestLabFullCycleGroundTruthWindows(t *testing.T) {
	file := func(override, def string) string {
		if override != "" {
			return override
		}
		return filepath.Join("..", "..", "..", "lab", "windows", def)
	}
	f, err := os.Open(file(os.Getenv("WIN_LAB_ENV"), ".win-lab.env"))
	if err != nil {
		t.Fatalf("windows lab not up (make windows-lab-up): %v", err)
	}
	defer f.Close()
	env := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "="); ok && !strings.HasPrefix(k, "#") {
			env[k] = strings.Trim(v, `"'`)
		}
	}
	host, tlsName := os.Getenv("WIN_LAB_DC_ADDR"), os.Getenv("WIN_LAB_TLS_NAME")
	if host == "" {
		host = "192.168.77.10"
	}
	if tlsName == "" {
		tlsName = "dc1.win.activediq.test"
	}
	caPath := file(os.Getenv("WIN_LAB_CA"), ".win-lab-ca.pem")
	keytab := file(os.Getenv("WIN_LAB_SVC_KEYTAB"), ".win-lab-svc.keytab")
	if _, err := os.Stat(keytab); err != nil {
		t.Fatalf("no keytab at %s: run lab/windows/bin/gssapi-lab keytab", keytab)
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		t.Fatal("bad windows lab CA")
	}
	srvEnv := envOf(map[string]string{"WIN_LAB_DC_ADDR": host, "WIN_LAB_TLS_NAME": tlsName, "WIN_LAB_SVC_KEYTAB": keytab, "WIN_LAB_CA": caPath})
	runFullCycleOracle(t, fcTarget{name: "windows", minBigGroup: 1501,
		rig: func(t *testing.T, s *storetest.Server) *reportsRig { return newRigFor(t, s, nil, srvEnv) },
		sess: func(t *testing.T) *ad.Session {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			sess, err := ad.Open(ctx, ad.Config{Servers: []string{host + ":636"}, ServerName: tlsName, RootCAs: pool, PageSize: 500,
				Credential: ad.Credential{BindName: "svc-activediq@win.activediq.test", Password: secret.FromBytes([]byte(env["WIN_LAB_SVC_PASSWORD"]))}})
			if err != nil {
				t.Fatalf("open windows ground-truth session: code %s", ad.CodeOf(err))
			}
			t.Cleanup(func() { _ = sess.Close() })
			return sess
		}})
}
