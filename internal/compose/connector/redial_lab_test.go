//go:build lab

package connector_test

// M2a-F1 S6: the production connector path (connector.Run's assembly: OpenBackend, Redialer, Guard,
// refused.mark) proven on the Samba lab through DC restarts, a cut network and a refused keytab. Only the
// enrolment load and the dial-out are substituted, as in TestLabRunServesVerifyAndReadOverTunnel; the
// requests reach the connector over a real fleet tunnel mux. Samba proves the wire path and the
// recovery logic; Windows KDC error text and lockout counting are the dc1 run (T-0790), not claimed here.
//
// The tests that stop or cut the lab DC run only under ADIQ_LAB_DESTRUCTIVE=1 (`make lab-test-redial`).

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/connector"
	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/dial"
	"github.com/skenzeriq/activediq/internal/platform/fleet/tunnelclient"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	"github.com/skenzeriq/activediq/internal/testlab"
)

const (
	// The bounds under test (plan M2a-F1 decisions 5a and 5b): an idle session dies about 25 s after a
	// cut (keepalive 10 s + 3 x 5 s); a call in flight at the cut ends by the 30 s request timeout.
	idleCutBound     = 25 * time.Second
	inFlightCutBound = 30 * time.Second
	margin           = 10 * time.Second
	recoverWithin    = 60 * time.Second
)

func needDestructive(t *testing.T) {
	t.Helper()
	if os.Getenv("ADIQ_LAB_DESTRUCTIVE") != "1" {
		t.Skip("stops or cuts the lab DC: run `make lab-test-redial` (ADIQ_LAB_DESTRUCTIVE=1)")
	}
}

// labProd is one production connector configuration over the lab: files in a private temp tree and the
// request the tests send.
type labProd struct {
	env      *testlab.Env
	cfg      config.Config
	dataDir  string
	ktFile   string
	describe *v1.DescribeRequest
}

// newLabProd writes the connector configuration with keytab as the credential file and reads the forest
// root GUID with a separate probe session (the lab-side truth a server would hold).
func newLabProd(t *testing.T, env *testlab.Env, keytab []byte) *labProd {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // the state directory's parent must be private (T-1218)
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(filepath.Join("..", "..", "..", "lab", ".lab-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	krbPort := os.Getenv("LAB_KRB_PORT")
	if krbPort == "" {
		t.Fatal("LAB_KRB_PORT not set (source lab/.lab.env)")
	}
	p := &labProd{env: env, dataDir: filepath.Join(dir, "data"), ktFile: filepath.Join(dir, "svc.keytab")}
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	p.writeKeytab(t, keytab)
	cb, _ := json.Marshal(map[string]any{"connection_id": "lab-conn-1", "enrollment_dir": filepath.Join(dir, "enroll"), "data_dir": p.dataDir,
		"servers": []string{"localhost:" + env.Port}, "server_name": labHost, "ca_file": caFile,
		"kerberos": map[string]any{"principal": labAccount, "realm": labRealm, "keytab_file": p.ktFile, "kdcs": []string{"localhost:" + krbPort}}})
	cfgPath := filepath.Join(dir, "connector.json")
	if err := os.WriteFile(cfgPath, cb, 0o600); err != nil {
		t.Fatal(err)
	}
	p.cfg = config.Config{ConnectorConfigPath: cfgPath}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	probe, err := ad.Open(ctx, ad.Config{Servers: []string{"localhost:" + env.Port}, ServerName: labHost, RootCAs: pool, PageSize: 500,
		Kerberos: &ad.Kerberos{Principal: labAccount, Realm: labRealm, Keytab: secret.FromBytes(keytab), KDCs: []string{"localhost:" + krbPort}}})
	if err != nil {
		t.Fatalf("probe session: %v", err)
	}
	defer probe.Close()
	rd, err := probe.RootDSE(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rootRef, _ := dn.ParseObjectRef(rd.RootDomainNamingContext)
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

// writeKeytab replaces the credential file's content in place (same path, same inode, owner-only).
func (p *labProd) writeKeytab(t *testing.T, b []byte) {
	t.Helper()
	if err := os.WriteFile(p.ktFile, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// opens counts calls of the production per-session opener the Redialer makes, around the real one.
type opens struct {
	mu sync.Mutex
	n  int
}

func (o *opens) count() int { o.mu.Lock(); defer o.mu.Unlock(); return o.n }

// open is the opener Run is given: the production assembly, with every per-session open counted.
func (o *opens) open(ctx context.Context, loc connector.Local, log *slog.Logger) (*connector.Backend, error) {
	b, err := connector.NewBuild(loc, log)
	if err != nil {
		return nil, err
	}
	return b.Serve(ctx, func(ctx context.Context) (service.Backend, error) {
		o.mu.Lock()
		o.n++
		o.mu.Unlock()
		return b.Open(ctx)
	})
}

// prodRun is a connector started through the run path: Run in a goroutine, the tunnel client for its
// binding once it serves.
type prodRun struct {
	done   chan error
	cancel context.CancelFunc
	cl     v1.ConnectorClient
}

// startProd runs the connector. If it serves, cl is set; if Run returns first (a refusal at start), err is
// its result and cl is nil.
func (p *labProd) startProd(t *testing.T, o *opens) (*prodRun, error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &prodRun{done: make(chan error, 1), cancel: cancel}
	served := make(chan tunnelclient.Config, 1)
	go func() {
		r.done <- connector.RunReal(ctx, p.cfg,
			func(string) (*dial.State, error) { return leafState(t, fleet.KindConnector), nil },
			o.open,
			func(ctx context.Context, c tunnelclient.Config) { served <- c; <-ctx.Done() })
	}()
	t.Cleanup(func() { cancel(); <-r.done })
	select {
	case err := <-r.done:
		r.done <- err // for the cleanup
		return r, err
	case c := <-served:
		tn, _ := tunnelFor(t, c.Binding, 15*time.Minute)
		r.cl = v1.NewConnectorClient(tn.srv.Conn())
		return r, nil
	case <-time.After(2 * time.Minute):
		t.Fatal("the connector neither served nor stopped within 2 minutes")
		return nil, nil
	}
}

// call sends one Describe over the tunnel with a deadline of limit. A cached answer with health
// UNAVAILABLE (CC-DESC-05: no DC reachable) is a failure here, not an answer.
func (p *labProd) call(r *prodRun, limit time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	resp, err := r.cl.Describe(ctx, p.describe)
	if err == nil && resp.GetHealth() == v1.HealthState_HEALTH_STATE_UNAVAILABLE {
		return errors.New("Describe answered from the cache with health UNAVAILABLE")
	}
	return err
}

// mustServe starts the connector and fails the test if it does not serve.
func (p *labProd) mustServe(t *testing.T, o *opens) *prodRun {
	t.Helper()
	r, err := p.startProd(t, o)
	if err != nil || r.cl == nil {
		t.Fatalf("connector did not start: %v", err)
	}
	if err := p.call(r, 30*time.Second); err != nil {
		t.Fatalf("control: first Describe: %v", err)
	}
	return r
}

// recovers polls Describe until it succeeds or within passes, and returns the time it took and how many
// calls failed first.
func (p *labProd) recovers(t *testing.T, r *prodRun, within time.Duration) (time.Duration, int) {
	t.Helper()
	start, failed := time.Now(), 0
	for {
		err := p.call(r, 45*time.Second)
		if err == nil {
			return time.Since(start), failed
		}
		failed++
		if time.Since(start) > within {
			t.Fatalf("Describe still fails %s later (%d failed calls): %v", within, failed, err)
		}
		time.Sleep(time.Second)
	}
}

// rotatedKeytab sets a new password for the lab account and returns the keytab for it: every keytab
// fetched before is now stale (the DC refuses it at the KDC).
func rotatedKeytab(t *testing.T, ctr string) []byte {
	t.Helper()
	script := `set -eu
P="$(head -c 24 /dev/urandom | base64 | tr -d "=+/")Aa1!"
samba-tool user setpassword ` + labAccount + ` --newpassword="$P" >/dev/null 2>&1
rm -f /tmp/t0703.keytab
samba-tool domain exportkeytab /tmp/t0703.keytab --principal=` + labAccount + `@` + labRealm + ` >/dev/null 2>&1`
	if out, err := exec.Command("docker", "exec", ctr, "sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("rotate password: %v\n%s", err, out)
	}
	return labFetchKeytab(t, ctr)
}

// A1 (M2a-F1): after the DC is stopped and started, the first calls that follow succeed on a new
// session, with no connector restart. The name keeps `make lab-test-redial` running it.
func TestLabProdConnectorDCRestart(t *testing.T) {
	needDestructive(t)
	env := testlab.Load(t)
	var o opens
	p := newLabProd(t, env, labKeytab(t, env.Container))
	r := p.mustServe(t, &o)
	before := o.count()

	t.Cleanup(func() { testlab.DockerDC(t, "start", env.Container); env.WaitDCHealthy(t, 3*time.Minute) })
	testlab.DockerDC(t, "stop", env.Container)
	if err := p.call(r, 45*time.Second); err == nil {
		t.Fatal("Describe succeeded with the DC stopped")
	}
	testlab.DockerDC(t, "start", env.Container)
	env.WaitDCHealthy(t, 3*time.Minute)
	took, failed := p.recovers(t, r, 30*time.Second)
	t.Logf("recovered %s after the DC was healthy (%d failed calls first); opens %d -> %d", took.Round(100*time.Millisecond), failed, before, o.count())
	if o.count() <= before {
		t.Errorf("opens = %d, want more than %d: the recovery must be a new session", o.count(), before)
	}
	select {
	case err := <-r.done:
		t.Fatalf("Run returned during the outage: %v", err)
	default:
	}
}

// netCut disconnects the lab DC from its docker network (no RST: the packets just stop) and returns the
// function that puts it back exactly as it was. The restore also runs at cleanup.
func netCut(t *testing.T, ctr string) (restore func()) {
	t.Helper()
	out, err := exec.Command("docker", "inspect", "-f", "{{json .NetworkSettings.Networks}}", ctr).Output()
	if err != nil {
		t.Fatalf("docker inspect: %v", err)
	}
	var nets map[string]struct {
		Aliases    []string
		IPAMConfig *struct{ IPv4Address string }
	}
	if err := json.Unmarshal(out, &nets); err != nil || len(nets) != 1 {
		t.Fatalf("the lab DC is on %d networks (%v), want exactly one", len(nets), err)
	}
	var name string
	var args []string
	for n, nt := range nets {
		name = n
		args = []string{"network", "connect"}
		if nt.IPAMConfig != nil && nt.IPAMConfig.IPv4Address != "" {
			args = append(args, "--ip", nt.IPAMConfig.IPv4Address)
		}
		for _, a := range nt.Aliases {
			args = append(args, "--alias", a)
		}
	}
	args = append(args, name, ctr)
	if out, err := exec.Command("docker", "network", "disconnect", name, ctr).CombinedOutput(); err != nil {
		t.Fatalf("docker network disconnect: %v: %s", err, out)
	}
	var once sync.Once
	restore = func() {
		once.Do(func() {
			if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
				t.Errorf("docker %s: %v: %s", strings.Join(args, " "), err, out)
			}
		})
	}
	t.Cleanup(restore)
	return restore
}

// A2, idle case: a cut with no call in flight. The session notices within the keepalive bound; after the
// network is back the next calls succeed on a new session.
func TestLabProdConnectorNetworkCutIdle(t *testing.T) {
	needDestructive(t)
	env := testlab.Load(t)
	var o opens
	p := newLabProd(t, env, labKeytab(t, env.Container))
	r := p.mustServe(t, &o)
	before := o.count()

	restore := netCut(t, env.Container)
	// The only way to see the session notice is to wait out the documented bound: nothing is called, so
	// nothing else would tell it.
	time.Sleep(idleCutBound + margin)
	restore()
	env.WaitDCHealthy(t, 3*time.Minute)
	took, failed := p.recovers(t, r, recoverWithin)
	t.Logf("idle cut: recovered %s after the network was back (%d failed calls first); opens %d -> %d", took.Round(100*time.Millisecond), failed, before, o.count())
	if o.count() <= before {
		t.Errorf("opens = %d, want more than %d: the dead session must have been replaced", o.count(), before)
	}
}

// A2, in-flight case: a call made at the cut is answered with an error within the 30 s request timeout
// (keepalive does not probe unacknowledged data), and the network coming back is enough for the next call.
func TestLabProdConnectorNetworkCutInFlight(t *testing.T) {
	needDestructive(t)
	env := testlab.Load(t)
	var o opens
	p := newLabProd(t, env, labKeytab(t, env.Container))
	r := p.mustServe(t, &o)

	restore := netCut(t, env.Container)
	start := time.Now()
	err := p.call(r, inFlightCutBound+2*margin)
	took := time.Since(start)
	if err == nil {
		t.Fatal("Describe succeeded with the network cut")
	}
	if took > inFlightCutBound+margin {
		t.Errorf("the call at the cut ended after %s, want at most %s (request timeout %s)", took.Round(time.Second), inFlightCutBound+margin, inFlightCutBound)
	}
	t.Logf("in-flight call at the cut ended after %s: %v", took.Round(100*time.Millisecond), err)
	restore()
	env.WaitDCHealthy(t, 3*time.Minute)
	took, failed := p.recovers(t, r, recoverWithin)
	t.Logf("in-flight cut: recovered %s after the network was back (%d failed calls first)", took.Round(100*time.Millisecond), failed)
}

// A4 + A6 (M2a-F1): a keytab the DC refuses at the first open stops the start with ErrCredentialRefused
// and leaves refused.mark; a second start with the same files makes no open at all; a corrected keytab
// starts normally and the mark no longer holds it back.
func TestLabProdConnectorBadKeytabRefusesAtStart(t *testing.T) {
	env := testlab.Load(t)
	stale := labKeytab(t, env.Container)
	p := newLabProd(t, env, stale)
	good := rotatedKeytab(t, env.Container) // the account's password changed: `stale` is now refused

	var first opens
	r, err := p.startProd(t, &first)
	if !errors.Is(err, connector.ErrCredentialRefused) || r.cl != nil {
		t.Fatalf("start with a refused keytab: err = %v, want connector.ErrCredentialRefused and no service", err)
	}
	if first.count() != 1 {
		t.Errorf("a refused start made %d opens, want 1", first.count())
	}
	markPath := filepath.Join(p.dataDir, "refused.mark")
	mark, err := os.ReadFile(markPath)
	if err != nil {
		t.Fatalf("refused.mark: %v", err)
	}
	if fi, _ := os.Stat(markPath); fi.Mode().Perm() != 0o600 {
		t.Errorf("refused.mark mode = %v, want 0600", fi.Mode().Perm())
	}
	for _, leak := range [][]byte{[]byte(labAccount), []byte(labRealm), stale} {
		if bytes.Contains(mark, leak) {
			t.Errorf("refused.mark holds credential material or identity: %q", leak)
		}
	}

	// The same files again: the mark holds the start, and nothing reaches the DC.
	var inner int
	err = runCounting(t, p, &inner)
	if !errors.Is(err, connector.ErrCredentialRefused) {
		t.Fatalf("second start with unchanged files: err = %v, want connector.ErrCredentialRefused", err)
	}
	if inner != 0 {
		t.Errorf("second start made %d per-session opens, want 0 (the mark must stop it before any bind)", inner)
	}

	// The corrected keytab, in the same place: the start proceeds.
	p.writeKeytab(t, good)
	var third opens
	r3, err := p.startProd(t, &third)
	if err != nil || r3.cl == nil {
		t.Fatalf("start after the keytab was fixed: %v", err)
	}
	if err := p.call(r3, 30*time.Second); err != nil {
		t.Fatalf("Describe after the fix: %v", err)
	}
}

// runCounting is a start whose per-session opens are counted in inner; it returns Run's result.
func runCounting(t *testing.T, p *labProd, inner *int) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	err := connector.RunReal(ctx, p.cfg,
		func(string) (*dial.State, error) { return leafState(t, fleet.KindConnector), nil },
		func(ctx context.Context, loc connector.Local, log *slog.Logger) (*connector.Backend, error) {
			b, err := connector.NewBuild(loc, log)
			if err != nil {
				return nil, err
			}
			return b.Serve(ctx, func(ctx context.Context) (service.Backend, error) { *inner++; return b.Open(ctx) })
		},
		func(ctx context.Context, _ tunnelclient.Config) { <-ctx.Done() })
	return err
}

// A5 (M2a-F1): a keytab the DC starts refusing while the connector runs latches it (no more binds); the
// corrected file, written over the old one, lets the next calls succeed without a restart.
func TestLabProdConnectorKeytabFixedInPlaceAfterLatch(t *testing.T) {
	needDestructive(t)
	env := testlab.Load(t)
	var o opens
	p := newLabProd(t, env, labKeytab(t, env.Container))
	r := p.mustServe(t, &o)

	good := rotatedKeytab(t, env.Container) // the file on disk is now the stale one
	t.Cleanup(func() { testlab.DockerDC(t, "start", env.Container); env.WaitDCHealthy(t, 3*time.Minute) })
	testlab.DockerDC(t, "stop", env.Container)
	testlab.DockerDC(t, "start", env.Container)
	env.WaitDCHealthy(t, 3*time.Minute)

	// The dead session is replaced with the stale keytab: the DC refuses it and the Guard latches.
	deadline := time.Now().Add(recoverWithin)
	for p.call(r, 45*time.Second) == nil {
		if time.Now().After(deadline) {
			t.Fatal("Describe kept succeeding with a refused keytab on a restarted DC")
		}
		time.Sleep(time.Second)
	}
	latched := o.count()
	for i := 0; i < 3; i++ {
		start := time.Now()
		if err := p.call(r, 45*time.Second); err == nil {
			t.Fatal("Describe succeeded while the keytab is refused")
		} else if d := time.Since(start); d > 10*time.Second {
			t.Errorf("a call while latched took %s: it should be refused at once, not retried against the DC", d.Round(time.Second))
		}
	}
	if o.count() > latched+1 {
		t.Errorf("opens while latched rose from %d to %d: the latch must stop new binds", latched, o.count())
	}

	p.writeKeytab(t, good)
	took, failed := p.recovers(t, r, 30*time.Second)
	t.Logf("recovered %s after the keytab was fixed in place (%d failed calls first)", took.Round(100*time.Millisecond), failed)
	select {
	case err := <-r.done:
		t.Fatalf("Run returned: %v (a latch is not a stop)", err)
	default:
	}
}
