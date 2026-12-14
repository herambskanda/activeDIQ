package connector

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/dial"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleettest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	fleetv1 "github.com/skenzeriq/activediq/internal/proto/activediq/fleet/v1"
)

const enrolTestToken = "enr1.tenant.single-use-secret"

type enrolServer struct {
	fleetv1.UnimplementedFleetServer
	t         *testing.T
	ca, srvCA fleettest.Authority
	kind      string
	calls     atomic.Int32
}

func (s *enrolServer) Enroll(_ context.Context, r *fleetv1.EnrollRequest) (*fleetv1.EnrollResponse, error) {
	s.calls.Add(1)
	csr, err := x509.ParseCertificateRequest(r.CsrDer)
	if err != nil || r.EnrollmentToken != enrolTestToken {
		return nil, status.Error(codes.Unauthenticated, "enrollment refused")
	}
	der := s.ca.Sign(s.t, &x509.Certificate{
		URIs:        fleet.URIs(tenant.New(), s.kind, "0198a000-0000-7000-8000-000000000001"),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}, csr.PublicKey)
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.srvCA.Cert.Raw})
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.ca.Cert.Raw})...)
	return &fleetv1.EnrollResponse{LeafCertificateDer: der, CaBundlePem: bundle,
		Endpoints: []*fleetv1.Endpoint{{Host: "fleet.example", Port: 8443}}}, nil
}

type enrolRig struct {
	srv           *enrolServer
	cfg           config.Config
	addr, pin     string
	enrollmentDir string
}

func startEnrol(t *testing.T, kind string) enrolRig {
	t.Helper()
	s := &enrolServer{t: t, ca: fleettest.NewAuthority(t, "tenant client CA"), srvCA: fleettest.NewAuthority(t, "installation server CA"), kind: kind}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gs := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{s.srvCA.ServerCert(t)}})))
	fleetv1.RegisterFleetServer(gs, s)
	go func() { _ = gs.Serve(l) }()
	t.Cleanup(gs.Stop)
	root := privDir(t)
	state := filepath.Join(root, "enrolment")
	conf := filepath.Join(root, "connector.json")
	doc := strings.NewReplacer("ROOT", filepath.ToSlash(root)).Replace(`{"connection_id":"c1","enrollment_dir":"ROOT/enrolment",` +
		`"data_dir":"ROOT/data","servers":["dc1.example"],"ca_file":"ROOT/ca.pem",` +
		`"kerberos":{"principal":"svc","realm":"EXAMPLE.COM","keytab_file":"ROOT/svc.keytab"}}`)
	if err := os.WriteFile(conf, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	return enrolRig{srv: s, cfg: config.Config{ConnectorConfigPath: conf}, addr: l.Addr().String(),
		pin: dial.Pin(sha256.Sum256(s.srvCA.Cert.RawSubjectPublicKeyInfo)).String(), enrollmentDir: state}
}

func enrolCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestEnrolWritesStateRunLoads(t *testing.T) {
	r := startEnrol(t, fleet.KindConnector)
	if err := Enrol(enrolCtx(t), r.cfg, r.addr, r.pin, enrolTestToken); err != nil {
		t.Fatal(err)
	}
	if _, err := dial.Load(r.enrollmentDir); err != nil {
		t.Fatalf("the state Run loads: %v", err)
	}
	// A second run keeps the working identity and does not spend the token.
	if err := Enrol(enrolCtx(t), r.cfg, r.addr, r.pin, enrolTestToken); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("second enrolment: %v", err)
	}
	if n := r.srv.calls.Load(); n != 1 {
		t.Fatalf("Enroll calls = %d, want 1", n)
	}
}

func TestEnrolRefusalsPersistNothing(t *testing.T) {
	wrongPin := "sha256:" + strings.Repeat("0", 64)
	for _, c := range []struct {
		name, kind, token, pin string
		want                   error
		calls                  int32
	}{
		{"token for another component kind", "addc", enrolTestToken, "", ErrNotConnectorToken, 1},
		{"refused token", fleet.KindConnector, "enr1.tenant.wrong-secret", "", nil, 1},
		{"wrong pin sends no token", fleet.KindConnector, enrolTestToken, wrongPin, dial.ErrUntrustedServer, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := startEnrol(t, c.kind)
			pin := r.pin
			if c.pin != "" {
				pin = c.pin
			}
			err := Enrol(enrolCtx(t), r.cfg, r.addr, pin, c.token)
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
				t.Fatalf("Enrol = %v, want %v", err, c.want)
			}
			if strings.Contains(err.Error(), c.token) {
				t.Fatalf("the error names the token: %v", err)
			}
			if _, err := dial.Load(r.enrollmentDir); !errors.Is(err, dial.ErrAbsent) {
				t.Fatalf("state after a refusal: %v", err)
			}
			if n := r.srv.calls.Load(); n != c.calls {
				t.Fatalf("Enroll calls = %d, want %d", n, c.calls)
			}
		})
	}
}

func TestReadEnrolToken(t *testing.T) {
	file := func(t *testing.T, content string, mode os.FileMode) string {
		p := filepath.Join(privDir(t), "token")
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if got, err := ReadEnrolToken(strings.NewReader("tok-in\nignored\n"), ""); err != nil || got != "tok-in" {
		t.Fatalf("stdin: %q, %v", got, err)
	}
	if got, err := ReadEnrolToken(nil, file(t, "tok-file\n", 0o600)); err != nil || got != "tok-file" {
		t.Fatalf("file: %q, %v", got, err)
	}
	for name, in := range map[string]struct{ stdin, path string }{
		"empty stdin":             {stdin: "\n"},
		"two words":               {stdin: "a b\n"},
		"oversize":                {stdin: strings.Repeat("a", maxTokenBytes+1)},
		"file others can read":    {path: file(t, "tok-secret", 0o644)},
		"oversize file":           {path: file(t, strings.Repeat("a", maxTokenBytes+1), 0o600)},
		"missing file":            {path: filepath.Join(privDir(t), "none")},
		"file with a second line": {path: file(t, "tok\nmore\n", 0o600)},
		"token passed as path":    {path: "tok-secret"},
	} {
		got, err := ReadEnrolToken(strings.NewReader(in.stdin), in.path)
		if !errors.Is(err, ErrToken) || got != "" || strings.Contains(err.Error(), "tok-secret") {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}
