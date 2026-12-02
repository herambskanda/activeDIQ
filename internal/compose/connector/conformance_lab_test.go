//go:build lab

package connector_test

import (
	"context"
	"crypto/x509"
	"encoding/json/v2"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/compose/connector"
	"github.com/skenzeriq/activediq/internal/compose/tunnelserve"
	"github.com/skenzeriq/activediq/internal/connector/conformance"
	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/dial"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleettest"
	"github.com/skenzeriq/activediq/internal/platform/fleet/gateway"
	"github.com/skenzeriq/activediq/internal/platform/fleet/tunnelclient"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	v1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	fleetv1 "github.com/skenzeriq/activediq/internal/proto/activediq/fleet/v1"
)

// T-1463 (fitness profile P3, transport half): the provider conformance suite of connector-contract §9
// against the Samba lab, under both transports. The embedded target is the production assembly
// (OpenBackend, then connector/service) behind an in-process gRPC listener; the remote target is the
// production Run path of cmd/connector dialling out over mTLS to a real fleet gateway serving the
// server's production tunnel adapter (compose/tunnelserve), with its Hub as the client. Only the enrolment load is substituted (the state is built, not enrolled).

func localFor(t testing.TB, ep conformance.Endpoint) connector.Local {
	t.Helper()
	return connector.Local{ConnectionID: ep.ConnectionID, EnrollmentDir: filepath.Join(ep.WorkDir, "enroll"), DataDir: filepath.Join(ep.WorkDir, "data"),
		Servers: ep.Servers, ServerName: ep.ServerName, CAFile: ep.CAFile,
		Kerberos: connector.LocalKerberos{Principal: ep.Principal, Realm: ep.Realm, KeytabFile: ep.KeytabFile, KDCs: ep.KDCs}}
}

type embeddedTarget struct{}

func (embeddedTarget) Name() string { return "embedded" }

func (embeddedTarget) CarriesErrorDetail() bool { return true }

func (embeddedTarget) Start(t testing.TB, ep conformance.Endpoint) conformance.Connector {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	be, err := connector.OpenBackend(ctx, localFor(t, ep), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatalf("embedded connector did not start: %v", err)
	}
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	v1.RegisterConnectorServer(srv, be.Service().Server())
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///embedded", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(); srv.Stop(); be.Close() })
	return v1.NewConnectorClient(conn)
}

type nopReporter struct{}

func (nopReporter) ProtocolError(context.Context, fleet.Identity, fleet.Violation) error { return nil }

// tunnelService is the Fleet service of the remote target: Tunnel is the server's production adapter,
// exactly what compose/server's Fleet service runs; Enroll stays unimplemented, the state is built.
type tunnelService struct {
	fleetv1.UnimplementedFleetServer
	deps tunnelserve.TunnelDeps
}

func (s tunnelService) Tunnel(st grpc.BidiStreamingServer[fleetv1.TunnelFrame, fleetv1.TunnelFrame]) error {
	return tunnelserve.ServeTunnel(s.deps, st)
}

type remoteTarget struct{}

func (remoteTarget) Name() string { return "remote" }

// CarriesErrorDetail is false: the fleet tunnel's CallClose carries a status code and fixed text only,
// so the ConnectorError detail never reaches the server (contract §7 and CC-ERR-01 require it). The
// cases fall back to the gRPC status. Return true when the tunnel carries the detail; the cases then
// require it, and TestConformanceRemoteTunnelDropsTheErrorDetail below fails to say so.
func (remoteTarget) CarriesErrorDetail() bool { return false }

func (remoteTarget) Start(t testing.TB, ep conformance.Endpoint) conformance.Connector {
	t.Helper()
	tid, comp := tenant.New(), "11111111-2222-4333-8444-555555555555"
	clientCA, serverCA := fleettest.NewAuthority(t, "tenant client CA"), fleettest.NewAuthority(t, "installation server CA")
	gw, err := gateway.NewGateway(gateway.Config{Methods: fleettest.Methods(fleetv1.Fleet_ServiceDesc),
		CAs: fleettest.CAs{tid: {clientCA.Cert}}, Components: &fleettest.Components{}, Recheck: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	bindings, err := tunnelserve.FleetBindings()
	if err != nil {
		t.Fatal(err)
	}
	hub := gateway.NewHub()
	svc := tunnelService{deps: tunnelserve.TunnelDeps{Hub: hub, Bindings: bindings, Reporter: nopReporter{}}}
	pool := gateway.NewCAIndex([]*x509.Certificate{clientCA.Cert})
	gs, err := gw.NewServer(serverCA.ServerCert(t), func() *gateway.CAIndex { return pool }, func(r grpc.ServiceRegistrar) { fleetv1.RegisterFleetServer(r, svc) })
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(l) }()
	port := uint16(l.Addr().(*net.TCPAddr).Port)

	state := &dial.State{Roots: []*x509.Certificate{serverCA.Cert}, Leaf: clientCA.ClientCert(t, tid, comp),
		Endpoints: []dial.Endpoint{{Host: "localhost", Port: port}}}
	loc := localFor(t, ep)
	cb, _ := json.Marshal(loc)
	cfgPath := filepath.Join(ep.WorkDir, "connector.json")
	if err := os.WriteFile(cfgPath, cb, 0o600); err != nil {
		t.Fatal(err)
	}
	runCtx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	done := make(chan error, 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		done <- connector.RunWith(runCtx, config.Config{ConnectorConfigPath: cfgPath},
			func(string) (*dial.State, error) { return state, nil }, connector.OpenBackend, tunnelclient.Run)
	}()
	t.Cleanup(func() { stop(); wg.Wait(); gs.Stop() })

	cl := v1.NewConnectorClient(hub.Conn(tid, comp))
	// The connector opens its AD session first, then dials; wait for the tunnel to attach. An empty
	// Describe is refused by the handler (InvalidArgument), which proves the tunnel carries calls.
	deadline := time.Now().Add(3 * time.Minute)
	for {
		select {
		case err := <-done:
			t.Fatalf("remote connector stopped before its tunnel attached: %v", err)
		default:
		}
		pctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, err := cl.Describe(pctx, &v1.DescribeRequest{})
		cancel()
		if err == nil || status.Code(err) != codes.Unavailable {
			return cl
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote connector's tunnel never attached: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func TestConformanceEmbedded(t *testing.T) { conformance.Run(t, embeddedTarget{}) }

func TestConformanceRemote(t *testing.T) { conformance.Run(t, remoteTarget{}) }

// brokenRemote is the remote target behind a transport stub that drops the contract name from every
// Describe answer, as a tunnel that lost a field would.
type brokenRemote struct{ remoteTarget }

func (b brokenRemote) CarriesErrorDetail() bool { return false }

func (b brokenRemote) Start(t testing.TB, ep conformance.Endpoint) conformance.Connector {
	return stripContract{b.remoteTarget.Start(t, ep)}
}

type stripContract struct{ conformance.Connector }

func (s stripContract) Describe(ctx context.Context, in *v1.DescribeRequest, opts ...grpc.CallOption) (*v1.DescribeResponse, error) {
	r, err := s.Connector.Describe(ctx, in, opts...)
	if r != nil {
		r.Contract = ""
	}
	return r, err
}

// AC2: a case that passes under the embedded transport fails under a broken remote one, and the failure
// names the target.
func TestConformanceNamesTheFailingTarget(t *testing.T) {
	const id = "CC-DESC-01"
	for _, r := range conformance.Check(t, embeddedTarget{}, id) {
		if r.Err != nil {
			t.Fatalf("control: %v", r)
		}
	}
	rs := conformance.Check(t, brokenRemote{}, id)
	if len(rs) != 1 || rs[0].Err == nil || rs[0].Target != "remote" || rs[0].ID != id {
		t.Fatalf("a broken remote transport was not caught and named: %v", rs)
	}
	t.Logf("caught: %v", rs[0])
}

// The remote transport's known gap, pinned: a refusal reaches the server as a gRPC status without its
// ConnectorError detail. When the tunnel is fixed this test fails, which is the signal to make
// remoteTarget.CarriesErrorDetail true so the conformance cases require the code on the wire.
func TestConformanceRemoteTunnelDropsTheErrorDetail(t *testing.T) {
	lab := conformance.LoadLab(t)
	cl := remoteTarget{}.Start(t, lab.Endpoint(t, lab.Servers()))
	other := &v1.DirectoryIdentity{Identity: &v1.DirectoryIdentity_AdForest{AdForest: &v1.AdForestIdentity{ForestRootNcGuid: &v1.Guid{Value: []byte("fedcba9876543210")}}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := cl.Describe(ctx, &v1.DescribeRequest{Connection: &v1.ConnectionRef{ConnectionId: "p3-conformance", DirectoryIdentity: other}})
	if err == nil {
		t.Fatal("a foreign directory identity was answered")
	}
	if len(status.Convert(err).Details()) != 0 {
		t.Fatalf("the tunnel now carries error details (%v): set remoteTarget.CarriesErrorDetail to true", status.Convert(err).Details())
	}
}

// TestConformanceRemoteIdentityMismatchStatus pins T-2613: the connector answers a foreign directory
// identity with InvalidArgument where contract §7 says FailedPrecondition, and CC-DESC-04 holds the
// status to what the connector does today. When the mapping is fixed this fails: hold CC-DESC-04
// (desc.go descWrongIdentity) to FailedPrecondition and delete this test.
func TestConformanceRemoteIdentityMismatchStatus(t *testing.T) {
	lab := conformance.LoadLab(t)
	cl := remoteTarget{}.Start(t, lab.Endpoint(t, lab.Servers()))
	other := &v1.DirectoryIdentity{Identity: &v1.DirectoryIdentity_AdForest{AdForest: &v1.AdForestIdentity{ForestRootNcGuid: &v1.Guid{Value: []byte("fedcba9876543210")}}}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := cl.Describe(ctx, &v1.DescribeRequest{Connection: &v1.ConnectionRef{ConnectionId: "p3-conformance", DirectoryIdentity: other}})
	if got := status.Code(err); got != codes.InvalidArgument {
		t.Fatalf("status %v: T-2613 looks fixed; hold CC-DESC-04 to the contract code and delete this test", got)
	}
}
