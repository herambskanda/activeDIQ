package connector_test

// M2a-F1 S4: the production connector re-dials through the Redialer, and every bind it makes (the
// session's and the per-DC reads') goes through one latch. The binds here are real: package ad dials a
// TLS listener and runs GSSAPI against a KDC that answers with a KRB-ERROR. No directory is involved,
// so a bind that would succeed is proven only in the lab.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/skenzeriq/activediq/internal/compose/connector"
	"github.com/skenzeriq/activediq/internal/connector/ad/adtest"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/connector/refusal"
	"github.com/skenzeriq/activediq/internal/connector/rights"
	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/connector/write"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/dn"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

const (
	wireRealm     = "LAB.TEST"
	wirePrincipal = "svc-wiring$"
	wirePassword  = "wiring-test-password"
	kdcPreauth    = 24 // KDC_ERR_PREAUTH_FAILED: in the refused table
	kdcPolicy     = 12 // KDC_ERR_POLICY: in neither table
	// One refused bind is two AS requests: go-krb5 answers the first error with pre-authentication.
	asPerRefusedBind = 2
)

type wiring struct {
	t        *testing.T
	kdc      *adtest.KDC
	path     string
	keytab   string
	loc      connector.Local
	logs     *syncBuffer
	conns    atomic.Int32 // TLS connections the fake DC accepted
	clockOff atomic.Int64
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// newWiring writes a real local configuration: a fake DC that only speaks TLS, a keytab and a KDC.
func newWiring(t *testing.T, code int32) *wiring {
	t.Helper()
	w := &wiring{t: t, kdc: adtest.NewKDC(t, wireRealm, code), logs: &syncBuffer{}}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // the state directory must be private (T-1218)
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, IsCA: true,
		BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			w.conns.Add(1)
			go func() { defer c.Close(); _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	ca := filepath.Join(dir, "ca.pem")
	w.keytab = filepath.Join(dir, "svc.keytab")
	w.write(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	w.write(w.keytab, adtest.Keytab(t, wirePrincipal, wireRealm, wirePassword))
	w.path = filepath.Join(dir, "connector.json")
	w.writeConfig(connector.Local{ConnectionID: "conn-1", EnrollmentDir: filepath.Join(dir, "enroll"), DataDir: dir,
		Servers: []string{"localhost:" + port}, CAFile: ca,
		Kerberos: connector.LocalKerberos{Principal: wirePrincipal, Realm: wireRealm, KeytabFile: w.keytab, KDCs: []string{w.kdc.Addr}}})
	if w.loc, err = connector.LoadLocal(w.path); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *wiring) write(path string, b []byte) {
	w.t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		w.t.Fatal(err)
	}
}

func (w *wiring) writeConfig(l connector.Local) {
	w.t.Helper()
	b, err := json.Marshal(l)
	if err != nil {
		w.t.Fatal(err)
	}
	w.write(w.path, b)
}

func (w *wiring) build() connector.Build {
	w.t.Helper()
	b, err := connector.NewBuild(w.loc, slog.New(slog.NewTextHandler(w.logs, nil)))
	if err != nil {
		w.t.Fatal(err)
	}
	b.SetClock(func() time.Time { return time.Now().Add(time.Duration(w.clockOff.Load())) })
	return b
}

// later moves the latch's clock past its re-read interval.
func (w *wiring) later() { w.clockOff.Add(int64(2 * time.Second)) }

func (w *wiring) rotateKeytab() {
	w.write(w.keytab, adtest.Keytab(w.t, wirePrincipal, wireRealm, wirePassword+"-next"))
}

// wantAS checks the AS requests the KDC saw so far.
func (w *wiring) wantAS(n int32) {
	w.t.Helper()
	if got := w.kdc.Requests.Load(); got != n {
		w.t.Fatalf("KDC saw %d AS requests, want %d", got, n)
	}
}

// session is a stand-in for one opened directory session.
type session struct {
	dead   atomic.Bool
	closed atomic.Int32
	calls  atomic.Int32
	v1.UnimplementedConnectorServer
}

func (s *session) Describe(context.Context, *v1.DescribeRequest) (*v1.DescribeResponse, error) {
	s.calls.Add(1)
	return &v1.DescribeResponse{}, nil
}

func fakeBackend(t *testing.T, srv v1.ConnectorServer, dead func() bool, closeFn func()) service.Backend {
	t.Helper()
	return service.Backend{Server: srv, Dead: dead, Close: closeFn, Identity: dirIdent, Self: dn.GUIDRef(guid.GUID{0x5e, 1})}
}

func (s *session) backend(t *testing.T) service.Backend {
	return fakeBackend(t, s, s.dead.Load, func() { s.closed.Add(1) })
}

func describe(be *connector.Backend) error {
	_, err := be.Server().Describe(context.Background(), &v1.DescribeRequest{})
	return err
}

func TestProdBackendMountsTheRedialerAndReplacesADeadSession(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	var sessions []*session
	be, err := w.build().Serve(context.Background(), func(context.Context) (service.Backend, error) {
		s := &session{}
		sessions = append(sessions, s)
		return s.backend(t), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := be.Server().(*service.Redialer); !ok {
		t.Fatalf("mounted %T, want the Redialer", be.Server())
	}
	if err := describe(be); err != nil {
		t.Fatal(err)
	}
	sessions[0].dead.Store(true)
	if err := describe(be); err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 2 || sessions[0].closed.Load() != 1 || sessions[0].calls.Load() != 1 || sessions[1].calls.Load() != 1 {
		t.Fatalf("sessions=%d: the dead one must be closed and the call served once on a new one", len(sessions))
	}
	be.Close()
	if sessions[1].closed.Load() != 1 {
		t.Fatal("closing the backend must close the current session")
	}
}

// A3: through the Redialer, a refused keytab binds exactly once however many requests arrive.
func TestKeytabRefusalLatches(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	first := &session{}
	var opened atomic.Int32
	be, err := b.Serve(context.Background(), func(ctx context.Context) (service.Backend, error) {
		if opened.Add(1) == 1 {
			return first.backend(t), nil
		}
		return b.Open(ctx) // the production opener
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	first.dead.Store(true)
	for range 20 {
		if describe(be) == nil {
			t.Fatal("a call was served with a refused keytab")
		}
	}
	w.wantAS(asPerRefusedBind)
	if opened.Load() != 2 || !b.Latched() {
		t.Fatalf("opens=%d latched=%v, want one re-open and a latch", opened.Load(), b.Latched())
	}
	if !strings.Contains(w.logs.String(), "credential refused") || !strings.Contains(w.logs.String(), "kdc code 24") {
		t.Fatalf("the latch is not logged with its code: %s", w.logs.String())
	}
}

// An unlisted code latches on the third bind, which shows each bind is recorded once, not twice.
func TestUnlistedKDCCodeIsRecordedOncePerBind(t *testing.T) {
	w := newWiring(t, kdcPolicy)
	b := w.build()
	for i := range 6 {
		_, err := b.Open(context.Background())
		if err == nil {
			t.Fatal("opened")
		}
		if want := i >= 2; b.Latched() != want {
			t.Fatalf("after open %d: latched=%v, want %v", i+1, b.Latched(), want)
		}
	}
	w.wantAS(3)
}

// A3: per-DC reads share the latch; concurrent ones bind once between them, and so do re-dials.
func TestOpenDCRefusalLatches(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	host := w.loc.Servers[0]
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, err := b.OpenDC(context.Background(), w.loc, host); !errors.Is(err, service.ErrCredentialRefused) && !b.Latched() {
				t.Errorf("per-DC open: %v", err)
			}
		})
	}
	wg.Wait()
	w.wantAS(asPerRefusedBind)
	dials := w.conns.Load()
	if _, err := b.OpenDC(context.Background(), w.loc, host); !errors.Is(err, service.ErrCredentialRefused) {
		t.Fatalf("latched per-DC open: %v", err)
	}
	if _, err := b.Open(context.Background()); !errors.Is(err, service.ErrCredentialRefused) {
		t.Fatalf("latched re-dial: %v", err)
	}
	w.later() // unchanged files never bind, however long it waits
	if _, err := b.OpenDC(context.Background(), w.loc, host); !errors.Is(err, service.ErrCredentialRefused) {
		t.Fatalf("latched per-DC open after the re-read: %v", err)
	}
	w.wantAS(asPerRefusedBind)
	if w.conns.Load() != dials {
		t.Fatal("a latched open must not even dial")
	}
	w.rotateKeytab() // A5: a changed keytab clears the latch and is the one bound with
	w.later()
	if _, err := b.OpenDC(context.Background(), w.loc, host); err == nil {
		t.Fatal("opened")
	}
	w.wantAS(2 * asPerRefusedBind)
}

// A5: a change to the local configuration clears the latch too, and the new content is read.
func TestRefusalClearsOnConfigChange(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	if _, err := b.Open(context.Background()); !errors.Is(err, service.ErrCredentialRefused) {
		t.Fatalf("first open: %v", err)
	}
	next := adtest.NewKDC(t, wireRealm, kdcPreauth)
	l := w.loc
	l.Kerberos.KDCs = []string{next.Addr}
	l.ConnectionID, l.DataDir = "conn-other", "/elsewhere"
	w.writeConfig(l)
	w.later()
	if b.Latched() {
		t.Fatal("a changed configuration must clear the latch")
	}
	if _, err := b.Open(context.Background()); err == nil {
		t.Fatal("opened")
	}
	w.wantAS(asPerRefusedBind)
	if next.Requests.Load() != asPerRefusedBind {
		t.Fatalf("the new KDC saw %d requests, want one bind", next.Requests.Load())
	}
	cur, err := b.Reload()
	if err != nil || cur.ConnectionID != "conn-1" || cur.DataDir != w.loc.DataDir || cur.Kerberos.KDCs[0] != next.Addr {
		t.Fatalf("reload %+v %v: enrolment-bound fields stay, the rest is read again", cur, err)
	}
}

// A refusal that arrives after the caller gave up is still recorded.
func TestRefusalIsKeptWhenTheCallerGivesUp(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.kdc.OnRequest = cancel
	if _, err := b.Open(ctx); err == nil {
		t.Fatal("opened")
	}
	if !b.Latched() {
		t.Fatal("the refusal was lost: the next call would bind again")
	}
}

func TestUnusableKeytabLatchesWithoutBinding(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	w.write(w.keytab, []byte("not a keytab"))
	if _, err := b.Open(context.Background()); !errors.Is(err, service.ErrCredentialRefused) {
		t.Fatalf("open: %v", err)
	}
	w.wantAS(0)
	if !b.Latched() || w.conns.Load() != 0 {
		t.Fatal("an unusable keytab must latch before any network traffic")
	}
	w.rotateKeytab()
	w.later()
	if b.Latched() {
		t.Fatal("a replaced keytab must clear the latch")
	}
}

// A per-DC read never binds as another identity than the session's.
func TestOpenDCRefusesAChangedPrincipal(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	l := w.loc
	l.Kerberos.Principal = "someone-else"
	w.writeConfig(l)
	if _, err := b.OpenDC(context.Background(), w.loc, w.loc.Servers[0]); err == nil {
		t.Fatal("opened")
	}
	w.wantAS(0)
}

// A8: neither the errors nor the log carry the keytab, the principal or the password.
func TestRefusalErrorsCarryNoValues(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	_, dcErr := b.OpenDC(context.Background(), w.loc, w.loc.Servers[0])
	_, openErr := b.Open(context.Background())
	kt, err := os.ReadFile(w.keytab)
	if err != nil {
		t.Fatal(err)
	}
	text := w.logs.String() + dcErr.Error() + openErr.Error()
	for _, secret := range []string{wirePrincipal, "svc-wiring", wirePassword, wireRealm, string(kt[len(kt)-32:])} {
		if strings.Contains(text, secret) {
			t.Errorf("a value reached an error or the log: %q", text)
		}
	}
}

func TestProductionConfigClosesOnTimeout(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	cfg, err := connector.AdConfig(w.loc)
	if err != nil || !cfg.CloseOnTimeout {
		t.Fatalf("CloseOnTimeout=%v err=%v: a cut during a request would go unnoticed", cfg.CloseOnTimeout, err)
	}
}

// dcSrc is fakeSrc bound to a chosen DC.
type dcSrc struct {
	fakeSrc
	dc guid.GUID
}

func (s dcSrc) BoundDC(context.Context) (*v1.DcIdentity, error) {
	return &v1.DcIdentity{DsaGuid: provider.GUIDToWire(s.dc), DnsHostname: "dc"}, nil
}

type readStream struct {
	grpc.ServerStreamingServer[v1.ReadResponse]
}

func (readStream) Context() context.Context    { return context.Background() }
func (readStream) Send(*v1.ReadResponse) error { return nil }

// A7: a call pinned to the DC of the lost session is refused after a re-dial to another DC.
func TestRedialPinMismatchRefused(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	other := guid.GUID{0x33, 4}
	dcs := []guid.GUID{dsa, other}
	var dead atomic.Bool
	var n int
	be, err := w.build().Serve(context.Background(), func(context.Context) (service.Backend, error) {
		gate, err := write.NewGateBook(nopBase{}, nil)
		if err != nil {
			return service.Backend{}, err
		}
		s, err := service.New(dcSrc{dc: dcs[n]}, service.Deps{Gate: gate, Epoch: rights.NewEpochState(nil, nil, nil)})
		if err != nil {
			return service.Backend{}, err
		}
		n++
		return fakeBackend(t, s.Server(), func() bool { return dead.Swap(false) }, func() {}), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	pinned := &v1.ReadRequest{Connection: &v1.ConnectionRef{ConnectionId: "c1", DirectoryIdentity: dirIdent},
		Guid: provider.GUIDToWire(objGUID), Attributes: []string{"cn"},
		Dc: &v1.DcSelection{PinnedDsaGuid: provider.GUIDToWire(dsa)}}
	if err := be.Server().Read(pinned, readStream{}); err != nil {
		t.Fatalf("pinned read on its own DC: %v", err)
	}
	dead.Store(true)
	var ref *refusal.Refusal
	if err := be.Server().Read(pinned, readStream{}); !errors.As(err, &ref) || ref.Err.GetCode() != v1.ErrorCode_ERROR_CODE_DC_PIN_MISMATCH {
		t.Fatalf("pinned read on another DC: %v", err)
	}
	if n != 2 {
		t.Fatalf("opens=%d, want 2", n)
	}
}

// The mounted server shares the opener's latch: it binds again once the keytab changes, without a
// restart.
func TestMountedServerBindsAgainAfterTheKeytabChanges(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	first := &session{}
	var opened atomic.Int32
	be, err := b.Serve(context.Background(), func(ctx context.Context) (service.Backend, error) {
		if opened.Add(1) == 1 {
			return first.backend(t), nil
		}
		return b.Open(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	defer be.Close()
	first.dead.Store(true)
	_ = describe(be)
	w.wantAS(asPerRefusedBind)
	w.rotateKeytab()
	w.later()
	// The Redialer backs off a few seconds after the failed open: call until it opens again.
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for deadline := time.After(8 * time.Second); w.kdc.Requests.Load() == asPerRefusedBind; {
		select {
		case <-tick.C:
			_ = describe(be)
		case <-deadline:
			t.Fatal("no bind with the new keytab: the mounted server latched for good")
		}
	}
	w.wantAS(2 * asPerRefusedBind)
}

// A re-dial's provider keeps the pins, and its per-DC opener goes through the latch.
func TestAssembledProviderKeepsPinsAndGuardsPerDCBinds(t *testing.T) {
	w := newWiring(t, kdcPreauth)
	b := w.build()
	pin := guid.GUID{0x77, 5}
	if err := b.Provider(dirIdent, w.loc).PinStore().PinC13(context.Background(), []guid.GUID{pin}); err != nil {
		t.Fatal(err)
	}
	next := b.Provider(dirIdent, w.loc)
	got, err := next.PinStore().PinnedC13(context.Background())
	if err != nil || len(got) != 1 || got[0] != pin {
		t.Fatalf("pins %v %v", got, err)
	}
	for range 3 {
		if _, err := next.OpenDC(context.Background(), w.loc.Servers[0]); err == nil {
			t.Fatal("opened")
		}
	}
	w.wantAS(asPerRefusedBind)
	if !b.Latched() {
		t.Fatal("a refused per-DC bind did not latch the connector")
	}
}

// A KDC that cannot be reached, or answers with a transient code, says nothing about the keytab.
func TestTransientKDCFailuresDoNotLatch(t *testing.T) {
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	unreachable := gone.Addr().String()
	gone.Close()
	for name, kdc := range map[string]string{"unreachable": unreachable, "clock skew": ""} {
		t.Run(name, func(t *testing.T) {
			w := newWiring(t, 37) // KRB_AP_ERR_SKEW
			if kdc != "" {
				l := w.loc
				l.Kerberos.KDCs = []string{kdc}
				w.writeConfig(l)
			}
			b := w.build()
			for range 5 {
				if _, err := b.Open(context.Background()); err == nil || errors.Is(err, service.ErrCredentialRefused) {
					t.Fatalf("open: %v", err)
				}
			}
			if b.Latched() {
				t.Fatal("latched")
			}
		})
	}
}

// A bind that waited for another one uses the files as they are when its turn comes.
func TestWaitingBindReadsTheCredentialAgain(t *testing.T) {
	w := newWiring(t, 37) // transient: the first bind leaves no latch behind
	arrived, release := make(chan struct{}, 8), make(chan struct{})
	w.kdc.OnRequest = func() { arrived <- struct{}{}; <-release }
	b := w.build()
	var wg sync.WaitGroup
	open := func() { wg.Go(func() { _, _ = b.Open(context.Background()) }) }
	open()
	<-arrived
	open()
	for w.conns.Load() < 2 { // the second has read its files and dialled
		runtime.Gosched()
	}
	w.write(w.keytab, []byte("not a keytab"))
	close(release)
	wg.Wait()
	w.wantAS(1)
	if !b.Latched() {
		t.Fatal("the waiting bind did not see the keytab that replaced the one it first read")
	}
}
