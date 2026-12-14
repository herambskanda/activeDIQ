//go:build lab && windowslab

package connector_test

// M2a-F1 S6, the one run on the Windows lab DC: the production connector path (connector.Run's assembly, as
// in redial_lab_test.go) against a real Windows KDC. Run it only through
// lab/windows/bin/connector-redial-lab, which holds the dc1 lock, checks the lockout headroom of the one
// account used here (svc-activediq), remakes its keytab and puts dc1 back afterwards.
//
// No wrong password is ever set on dc1: a "refused keytab" is a local copy of the good keytab with its key
// bytes flipped. Every Kerberos message goes through kdcProxy, which forwards at most one bind (2 AS-REQs)
// each time it is armed, so a latch that fails to hold cannot reach the lockout threshold.

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/go-krb5/krb5/keytab"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/connector"
	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

const (
	winRedialAccount = "svc-activediq"
	winRedialRealm   = "WIN.ACTIVEDIQ.TEST"
	winRedialVMID    = "119" // dc1 in the Proxmox lab pool
	asReqsPerBind    = 2     // AS-REQ without pre-authentication, then the one that carries it
	winBootWithin    = 8 * time.Minute
)

func winEnv(t *testing.T, key string) string {
	t.Helper()
	v := os.Getenv(key)
	if v == "" {
		t.Fatalf("%s not set: run lab/windows/bin/connector-redial-lab", key)
	}
	return v
}

// kdcProxy forwards Kerberos over TCP to dc1 and counts AS-REQs. While armed it forwards one bind's worth
// and drops every later AS-REQ before it reaches the KDC.
type kdcProxy struct {
	target, addr string

	mu          sync.Mutex
	asReqs      int
	armed       bool
	allowedUpTo int
}

func newKDCProxy(t *testing.T, target string) *kdcProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	p := &kdcProxy{target: target, addr: l.Addr().String()}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *kdcProxy) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	req, err := readKrbFrame(c)
	if err != nil {
		return
	}
	if len(req) > 4 && req[4] == 0x6a { // [APPLICATION 10]: AS-REQ (RFC 4120 section 5.4.1)
		p.mu.Lock()
		p.asReqs++
		drop := p.armed && p.asReqs > p.allowedUpTo
		p.mu.Unlock()
		if drop {
			return
		}
	}
	up, err := net.DialTimeout("tcp", p.target, 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()
	_ = up.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := up.Write(req); err != nil {
		return
	}
	if rep, err := readKrbFrame(up); err == nil {
		_, _ = c.Write(rep)
	}
}

// readKrbFrame reads one length-prefixed Kerberos TCP message, prefix included.
func readKrbFrame(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n > 64<<10 {
		return nil, errors.New("oversize kerberos message")
	}
	b := make([]byte, 4+n)
	copy(b, h[:])
	_, err := io.ReadFull(r, b[4:])
	return b, err
}

func (p *kdcProxy) count() int { p.mu.Lock(); defer p.mu.Unlock(); return p.asReqs }

func (p *kdcProxy) arm() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.armed, p.allowedUpTo = true, p.asReqs+asReqsPerBind
	return p.asReqs
}

func (p *kdcProxy) disarm() { p.mu.Lock(); defer p.mu.Unlock(); p.armed = false }

// winProd is the lab connector configuration over dc1, the KDC proxy in front of it, and the two keytabs.
type winProd struct {
	*labProd
	kdc       *kdcProxy
	good, bad []byte
	probeCfg  func() ad.Config // the good keytab straight to dc1, not through the proxy
}

func newWinProd(t *testing.T) *winProd {
	t.Helper()
	addr, serverName := winEnv(t, "WIN_LAB_DC_ADDR"), winEnv(t, "WIN_LAB_TLS_NAME")
	caPEM, err := os.ReadFile(winEnv(t, "WIN_LAB_CA"))
	if err != nil {
		t.Fatal(err)
	}
	good, err := os.ReadFile(winEnv(t, "WIN_LAB_SVC_KEYTAB"))
	if err != nil {
		t.Fatal(err)
	}
	kt := keytab.New()
	if err := kt.Unmarshal(good); err != nil {
		t.Fatal("the service keytab does not parse")
	}
	for i := range kt.Entries {
		for j := range kt.Entries[i].Key.KeyValue {
			kt.Entries[i].Key.KeyValue[j] ^= 0xA5
		}
	}
	bad, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := &winProd{labProd: &labProd{dataDir: filepath.Join(dir, "data"), ktFile: filepath.Join(dir, "svc.keytab")},
		kdc: newKDCProxy(t, net.JoinHostPort(addr, "88")), good: good, bad: bad}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	server := net.JoinHostPort(addr, "636")
	cb, err := json.Marshal(map[string]any{"connection_id": "lab-conn-1", "enrollment_dir": filepath.Join(dir, "enroll"), "data_dir": p.dataDir,
		"servers": []string{server}, "server_name": serverName, "ca_file": caFile,
		"kerberos": map[string]any{"principal": winRedialAccount, "realm": winRedialRealm, "keytab_file": p.ktFile, "kdcs": []string{p.kdc.addr}}})
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "connector.json")
	if err := os.WriteFile(cfgPath, cb, 0o600); err != nil {
		t.Fatal(err)
	}
	p.cfg = config.Config{ConnectorConfigPath: cfgPath}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("WIN_LAB_CA is not PEM")
	}
	p.probeCfg = func() ad.Config {
		return ad.Config{Servers: []string{server}, ServerName: serverName, RootCAs: pool, PageSize: 500,
			Kerberos: &ad.Kerberos{Principal: winRedialAccount, Realm: winRedialRealm, Keytab: secret.FromBytes(good),
				KDCs: []string{net.JoinHostPort(addr, "88")}}}
	}
	probe := p.waitDC(t)
	defer probe.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	rd, err := probe.RootDSE(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rootRef, err := dn.ParseObjectRef(rd.RootDomainNamingContext)
	if err != nil {
		t.Fatal(err)
	}
	head, err := probe.Read(ctx, rootRef, []string{"objectGUID"}, ad.ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rg, err := head.GUID()
	if err != nil {
		t.Fatal(err)
	}
	p.describe = &v1.DescribeRequest{Connection: &v1.ConnectionRef{ConnectionId: "lab-conn-1",
		DirectoryIdentity: &v1.DirectoryIdentity{Identity: &v1.DirectoryIdentity_AdForest{
			AdForest: &v1.AdForestIdentity{ForestRootNcGuid: provider.GUIDToWire(rg)}}}}}
	return p
}

// waitDC waits until dc1 accepts the good keytab over LDAPS (it has booted) and returns that session.
// Only the good keytab is used, so the waiting cannot count towards lockout.
func (p *winProd) waitDC(t *testing.T) *ad.Session {
	t.Helper()
	deadline := time.Now().Add(winBootWithin)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		s, err := ad.Open(ctx, p.probeCfg())
		cancel()
		if err == nil {
			return s
		}
		if ad.CredentialRefused(err) {
			t.Fatalf("dc1 refuses the good keytab, not retrying: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("dc1 not ready after %s: %v", winBootWithin, err)
		}
		time.Sleep(10 * time.Second)
	}
}

func proxmoxDC1(verb string) ([]byte, error) {
	return exec.Command(filepath.Join("..", "..", "..", "lab", "proxmox", "bin", "proxmox-lab"), verb, winRedialVMID).CombinedOutput()
}

// powerOff is a hard stop of VM 119: no FIN and no RST reach the connector, so this is the cut as well as
// the first half of the restart.
func powerOff(t *testing.T) {
	t.Helper()
	if out, err := proxmoxDC1("stop"); err != nil {
		t.Fatalf("proxmox-lab stop %s: %v: %s", winRedialVMID, err, out)
	}
	t.Log("dc1 (VM 119) powered off")
}

func (p *winProd) powerOn(t *testing.T) {
	t.Helper()
	if out, err := proxmoxDC1("start"); err != nil {
		t.Fatalf("proxmox-lab start %s: %v: %s", winRedialVMID, err, out)
	}
	p.waitDC(t).Close()
	t.Log("dc1 (VM 119) started and accepting the good keytab")
}

// A3 + A6: a keytab the Windows KDC refuses at start stops it after one bind and leaves refused.mark; the
// same files again bind not at all; the fixed keytab starts. No change to dc1's state.
func TestWindowsLabConnectorRedialBootRefusal(t *testing.T) {
	p := newWinProd(t)
	base := p.kdc.arm()
	p.writeKeytab(t, p.bad)

	var first opens
	r, err := p.startProd(t, &first)
	if !errors.Is(err, connector.ErrCredentialRefused) || r.cl != nil {
		t.Fatalf("start with a refused keytab: err = %v, want connector.ErrCredentialRefused and no service", err)
	}
	t.Logf("refusal: %v; opens %d, AS-REQs %d", err, first.count(), p.kdc.count()-base)
	if first.count() != 1 || p.kdc.count()-base != asReqsPerBind {
		t.Errorf("opens = %d, AS-REQs = %d, want 1 and %d", first.count(), p.kdc.count()-base, asReqsPerBind)
	}
	if fi, err := os.Stat(filepath.Join(p.dataDir, "refused.mark")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("refused.mark: %v, want a 0600 file", err)
	}

	seen, inner := p.kdc.count(), 0
	if err := runCounting(t, p.labProd, &inner); !errors.Is(err, connector.ErrCredentialRefused) {
		t.Fatalf("second start with unchanged files: err = %v, want connector.ErrCredentialRefused", err)
	}
	if inner != 0 || p.kdc.count() != seen {
		t.Errorf("second start: opens = %d, AS-REQs = %d, want 0 and 0", inner, p.kdc.count()-seen)
	}

	p.kdc.disarm()
	p.writeKeytab(t, p.good)
	var third opens
	p.mustServe(t, &third)
}

// A1, A2, A3, A5 on a running connector, with two hard power cycles of dc1:
// cycle 1 cuts it under a call in flight; cycle 2 cuts it while idle, with the keytab turned bad meanwhile.
func TestWindowsLabConnectorRedialPowerCycle(t *testing.T) {
	if os.Getenv("DIQ_REDIAL_RESTART") != "1" {
		t.Skip("powers dc1 off and on: run connector-redial-lab --restart-dc1")
	}
	p := newWinProd(t)
	p.writeKeytab(t, p.good)
	var o opens
	r := p.mustServe(t, &o)
	// Also on failure: start dc1 (an error only means it is already running). The runner checks again.
	t.Cleanup(func() { _, _ = proxmoxDC1("start") })

	before := o.count()
	powerOff(t)
	start := time.Now()
	err := p.call(r, inFlightCutBound+2*margin)
	took := time.Since(start)
	if err == nil {
		t.Fatal("Describe succeeded with dc1 off")
	}
	t.Logf("call at the cut ended after %s: %v", took.Round(100*time.Millisecond), err)
	if took > inFlightCutBound+margin {
		t.Errorf("the call at the cut took %s, want at most %s", took.Round(time.Second), inFlightCutBound+margin)
	}
	p.powerOn(t)
	took, failed := p.recovers(t, r, recoverWithin)
	t.Logf("cycle 1: recovered %s after dc1 was ready (%d failed calls first); opens %d -> %d", took.Round(100*time.Millisecond), failed, before, o.count())
	if o.count() <= before {
		t.Errorf("opens = %d, want more than %d: the recovery must be a new session", o.count(), before)
	}

	powerOff(t)
	base := p.kdc.arm() // armed before the bad keytab exists on disk
	p.writeKeytab(t, p.bad)
	time.Sleep(idleCutBound + margin) // nothing is called: only keepalive can notice the cut
	p.powerOn(t)
	before = o.count()
	if err := p.call(r, 45*time.Second); err == nil {
		t.Fatal("Describe succeeded with a refused keytab after the restart")
	} else {
		t.Logf("first call after the idle cut, bad keytab: %v", err)
	}
	// One new open on the very first call also shows the idle session was found dead without traffic.
	if o.count() != before+1 || p.kdc.count()-base != asReqsPerBind {
		t.Errorf("first call: opens +%d, AS-REQs %d, want +1 and %d", o.count()-before, p.kdc.count()-base, asReqsPerBind)
	}
	latched, seen := o.count(), p.kdc.count()
	for range 5 {
		time.Sleep(3 * time.Second) // past the 1 s fingerprint recheck and the 2-10 s re-dial backoff
		if p.call(r, 45*time.Second) == nil {
			t.Fatal("Describe succeeded while the keytab is refused")
		}
	}
	t.Logf("latched: 5 calls over 15 s, opens +%d, AS-REQs +%d", o.count()-latched, p.kdc.count()-seen)
	if p.kdc.count() != seen {
		t.Errorf("AS-REQs while latched rose by %d, want 0", p.kdc.count()-seen)
	}

	p.kdc.disarm()
	p.writeKeytab(t, p.good)
	took, failed = p.recovers(t, r, 30*time.Second)
	t.Logf("cycle 2: recovered %s after the keytab was fixed (%d failed calls first)", took.Round(100*time.Millisecond), failed)
	select {
	case err := <-r.done:
		t.Fatalf("Run returned: %v (a latch is not a stop)", err)
	default:
	}
}
