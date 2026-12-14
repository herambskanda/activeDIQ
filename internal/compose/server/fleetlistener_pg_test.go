package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/connectorbind"
	"github.com/skenzeriq/activediq/internal/compose/tunnelbind"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/fleet/gateway"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/keys/keystest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	fleetv1 "github.com/skenzeriq/activediq/internal/proto/activediq/fleet/v1"
)

const fleetTestHost = "fleet.example.test"

// The composed listener on a real database: off by default, fails closed on a name no certificate may
// carry, presents [leaf, server CA], and takes a component from token to attached tunnel.
func TestFleetListener(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewMigratedDatabase(t)
		db, err := store.Open(ctx, store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		kek := keystest.New("kek-1")
		ch := audit.NewChainer(db)
		tid, err := bootstrapTenant(ctx, config.Config{InstanceID: "node-1"}, db, ch, kek, jobs.NewRegistry(), nil)
		if err != nil {
			t.Fatal(err)
		}
		alerts, err := newQueueAlerter(db, ch, nil)
		if err != nil {
			t.Fatal(err)
		}
		enroller, err := buildEnroller(ctx, fleetEnrollerDeps{DB: db, Audit: ch, Keys: keys.NewStore(kek).KeySource(),
			Authz: enrAllow{}, StepUp: enrAllow{}, Alerts: alerts}, tid)
		if err != nil {
			t.Fatal(err)
		}
		hub := gateway.NewHub()
		tunnel, err := buildTunnelDeps(hub, db, ch)
		if err != nil {
			t.Fatal(err)
		}
		deps := fleetListenerDeps{DB: db, Chainer: ch, KEK: kek, Enroller: enroller, Tunnel: tunnel, Alerts: alerts}
		// TestFleetListenerOffByDefault: no listener, and no installation state is created.
		if l, err := startFleet(ctx, config.Config{}, deps); l != nil || err != nil {
			t.Fatalf("off: %v %v", l, err)
		}
		if enroller.InstallationKeys != nil || enroller.Endpoints != nil {
			t.Fatal("an off listener configured the enroller")
		}
		cfg := config.Config{FleetAddr: "127.0.0.1:0", FleetEndpoints: []config.FleetEndpoint{{Host: "127.0.0.1", Port: 8443}}}
		if l, err := startFleet(ctx, cfg, deps); err == nil {
			l.close()
			t.Fatal("a loopback endpoint was accepted")
		}

		cfg.FleetEndpoints[0].Host = fleetTestHost
		for range 2 { // the second start is a restart over the same installation state
			l, err := startFleet(ctx, cfg, deps)
			if err != nil {
				t.Fatal(err)
			}
			l.close()
		}
		l, err := startFleet(ctx, cfg, deps)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(l.close)

		// FCS-6: exactly [leaf, server CA], and the CA is the pinned one.
		presented := l.cert.Load().Certificate
		if len(presented) != 2 {
			t.Fatalf("chain of %d", len(presented))
		}
		ca, err := x509.ParseCertificate(presented[1])
		if err != nil || fleetsql.PinOf(ca) != l.pin {
			t.Fatalf("pin %q: %v", l.pin, err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca)
		clientTLS := func(certs ...tls.Certificate) *tls.Config {
			return &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: fleetTestHost, Certificates: certs, NextProtos: []string{"h2"}}
		}
		tc, err := tls.Dial("tcp", l.addr, clientTLS())
		if err != nil {
			t.Fatal(err)
		}
		if got := tc.ConnectionState().PeerCertificates; len(got) != 2 || !got[1].Equal(ca) {
			t.Fatalf("presented %d certificates", len(got))
		}
		_ = tc.Close()
		if plain, err := net.DialTimeout("tcp", l.addr, time.Second); err == nil {
			_ = plain.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = plain.Write([]byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
			buf := make([]byte, 64)
			if n, _ := plain.Read(buf); n > 0 && buf[0] != 0x15 { // 0x15: a TLS alert
				t.Fatalf("plaintext answered %q", buf[:n])
			}
			_ = plain.Close()
		}

		// TestEnrolAttachServes.
		issued, err := enroller.Enrollment.Issue(ctx, tid, apihost.Principal{ID: "11111111-1111-4111-8111-111111111111", Kind: apihost.KindSession, Tenant: tid.String()},
			fleetsql.NewComponent{Kind: fleetsql.Kind("connector"), Name: "connector-1"})
		if err != nil {
			t.Fatal(err)
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
		if err != nil {
			t.Fatal(err)
		}
		dial := func(certs ...tls.Certificate) *grpc.ClientConn {
			cc, err := grpc.NewClient("passthrough:///"+l.addr, grpc.WithTransportCredentials(credentials.NewTLS(clientTLS(certs...))))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cc.Close() })
			return cc
		}
		anon := fleetv1.NewFleetClient(dial())
		token := issued.Token.String()
		resp, err := anon.Enroll(ctx, &fleetv1.EnrollRequest{EnrollmentToken: token, CsrDer: csr})
		if err != nil {
			t.Fatal(err)
		}
		if len(resp.GetEndpoints()) != 1 || resp.GetEndpoints()[0].GetHost() != fleetTestHost {
			t.Fatalf("endpoints %v", resp.GetEndpoints())
		}
		for name, bad := range map[string]string{"used": token, "wrong": token + "x"} {
			if _, err := anon.Enroll(ctx, &fleetv1.EnrollRequest{EnrollmentToken: bad, CsrDer: csr}); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("%s token: %v", name, status.Code(err))
			}
		}
		// No client certificate, no tunnel.
		if st, err := fleetv1.NewFleetClient(dial()).Tunnel(ctx); err == nil {
			if _, err := st.Recv(); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("tunnel without a certificate: %v", status.Code(err))
			}
		}
		leaf, err := x509.ParseCertificate(resp.GetLeafCertificateDer())
		if err != nil {
			t.Fatal(err)
		}
		id, err := fleet.IdentityOf(leaf)
		if err != nil || id.Tenant != tid {
			t.Fatalf("identity %v %v", id.Tenant, err)
		}
		binding, err := connectorbind.TunnelBinding(connectorv1.UnimplementedConnectorServer{})
		if err != nil {
			t.Fatal(err)
		}
		cc := dial(tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key})
		rctx, stop := context.WithCancel(ctx)
		t.Cleanup(stop)
		var attached atomic.Bool
		go func() {
			for rctx.Err() == nil { // redial until the pool holds the tenant's new CA
				if st, err := tunnelbind.Open(rctx, cc); err == nil {
					if m, err := fleet.NewMux(fleet.MuxConfig{Role: fleet.RoleComponent, Identity: id, Binding: binding, Transport: st}); err == nil {
						_ = m.Run(rctx)
						m.Close()
					}
				}
				time.Sleep(200 * time.Millisecond)
			}
		}()
		for end := time.Now().Add(30 * time.Second); !attached.Load(); time.Sleep(50 * time.Millisecond) {
			_, err := connectorv1.NewConnectorClient(hub.Conn(tid, id.ComponentID)).Describe(ctx, &connectorv1.DescribeRequest{})
			attached.Store(status.Code(err) == codes.Unimplemented)
			if time.Now().After(end) {
				t.Fatalf("tunnel never served: %v", status.Code(err))
			}
		}

		// The installation records are on the platform chain, which verifies: one key creation, and one
		// certificate for each of the three starts.
		ik, err := keys.NewInstallationKeys(kek, installationAudit{db: db, sink: ch})
		if err != nil {
			t.Fatal(err)
		}
		b, err := audit.NewPlatformCheckpointer(ch, ik).ExportPlatform(ctx, db,
			authority.Chain{Requester: authority.Principal{ID: "operator", Kind: authority.Human}}, 0, 0)
		if err != nil && !errors.Is(err, audit.ErrAnchor) {
			t.Fatal(err)
		}
		if len(b.Keys) != 1 {
			t.Fatalf("%d checkpoint keys", len(b.Keys))
		}
		if res := chain.Verify(b, chain.Options{Pinned: []string{b.Keys[0].KeyID}}); res.Status == chain.Failed {
			t.Fatalf("platform chain: %+v", res)
		}
		got := map[string]int{}
		for _, e := range b.Events {
			env, err := chain.ParseEnvelope(e.Envelope)
			if err != nil {
				t.Fatal(err)
			}
			got[env.Kind]++
		}
		if got["keys.installation_dek.create"] != 1 || got["fleet.server_cert.issued"] != 3 {
			t.Fatalf("platform events: %v", got)
		}
	})
}

// The renewal replaces the certificate once it is past two thirds of its life, and keeps the old one
// when signing fails.
func TestRenewServerCert(t *testing.T) {
	old := &tls.Certificate{Leaf: &x509.Certificate{NotBefore: time.Now().Add(-21 * 24 * time.Hour), NotAfter: time.Now().Add(9 * 24 * time.Hour)}}
	fresh := tls.Certificate{Leaf: &x509.Certificate{NotBefore: time.Now(), NotAfter: time.Now().Add(30 * 24 * time.Hour)}}
	var cur atomic.Pointer[tls.Certificate]
	cur.Store(old)
	run := func(sign func(context.Context) (tls.Certificate, error)) (failures int) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		renewServerCert(ctx, &cur, sign, func(context.Context, error) { failures++ })
		return failures
	}
	if n := run(func(context.Context) (tls.Certificate, error) {
		return tls.Certificate{}, fleetsql.ErrServerCAUnavailable
	}); n != 1 || cur.Load() != old {
		t.Fatalf("failed renewal: %d failures, replaced %v", n, cur.Load() != old)
	}
	if n := run(func(context.Context) (tls.Certificate, error) { return fresh, nil }); n != 0 || cur.Load().Leaf != fresh.Leaf {
		t.Fatalf("renewal: %d failures", n)
	}
}
