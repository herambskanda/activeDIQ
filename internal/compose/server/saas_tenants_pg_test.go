package server_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/skenzeriq/activediq/internal/compose/connectorbind"
	"github.com/skenzeriq/activediq/internal/compose/profile"
	"github.com/skenzeriq/activediq/internal/compose/server"
	"github.com/skenzeriq/activediq/internal/compose/tunnelbind"
	"github.com/skenzeriq/activediq/internal/connector/ad"
	"github.com/skenzeriq/activediq/internal/connector/credential"
	"github.com/skenzeriq/activediq/internal/connector/credential/credentialtest"
	"github.com/skenzeriq/activediq/internal/connector/graph"
	"github.com/skenzeriq/activediq/internal/connector/graph/graphtest"
	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/connector/rights"
	"github.com/skenzeriq/activediq/internal/connector/service"
	"github.com/skenzeriq/activediq/internal/connector/write"
	"github.com/skenzeriq/activediq/internal/directory/attr/guid"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/ldapfilter"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	authctx "github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/fleet"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleetsql"
	"github.com/skenzeriq/activediq/internal/platform/fleet/fleettest"
	"github.com/skenzeriq/activediq/internal/platform/fleet/gateway"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
	fleetv1 "github.com/skenzeriq/activediq/internal/proto/activediq/fleet/v1"
)

// ADR-0002 activation row P4 (T-1465): the saas profile holds many tenants in one cell, and a customer's
// remote connector and its Entra application certificate are the two credentials that must never reach
// another tenant. This file composes the pieces the saas cell is made of, over the real gateway, the
// real fleet service and hub, the real connection registry on PostgreSQL with row-level security, and
// the connector's own Read, Plan, Apply and Verify handlers on the component side of the tunnel:
//
//   - two tenants, each with its own tenant client CA, one remote connector (own fleet certificate,
//     own directory identity) and one connection bound to it;
//   - a fake Graph endpoint per tenant's Entra application (graphtest), each registered with its own
//     certificate.
//
// It proves what neither gateway_test.go TestTenantBoundToIssuer (the certificate-to-tenant binding),
// fleetproof TestCertificateFromAnotherCAOrTenantIsRefused (the CA binding) nor graph_test.go
// TestTokenForOtherTenantRefused (the Graph tenant claim) can prove alone: that the pieces together
// leave no path from one tenant's credentials to another tenant's data.

// saasSink accepts the audit events the real fleetsql.TunnelReporter appends; the P4 proof asserts
// on directory rows and handler counters, not on the audit trail.
type saasSink struct{}

func (saasSink) Append(_ context.Context, _ store.Tx, ev audit.Event) error { return ev.Validate() }

func saasWaitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

const (
	saasCompA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	saasCompB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

// saasConnector is the directory side of one tenant's remote connector: a source and a provider whose
// answers name only that tenant's directory, and which count every call that reaches them past the
// request-shape and identity checks.
type saasConnector struct {
	ident *connectorv1.DirectoryIdentity
	dn    string
	conn  string // the connection id this connector is bound to
	reads atomic.Int32
	plans atomic.Int32
}

var saasObj = guid.GUID{0xaa, 2}

func (c *saasConnector) Identity() *connectorv1.DirectoryIdentity { return c.ident }
func (c *saasConnector) BoundDC(context.Context) (*connectorv1.DcIdentity, error) {
	return &connectorv1.DcIdentity{DsaGuid: provider.GUIDToWire(guid.GUID{0x22, 3}), DnsHostname: "dc1"}, nil
}
func (c *saasConnector) Read(context.Context, guid.GUID, []string, int) (*ad.Entry, error) {
	c.reads.Add(1)
	return ad.NewEntry(c.dn, map[string][][]byte{
		"objectGUID": {saasObj.Bytes()}, "cn": {[]byte("user")}, "instanceType": {[]byte("4")}}), nil
}
func (c *saasConnector) Parent(context.Context, *ad.Entry) (guid.GUID, bool, error) {
	return guid.GUID{0xaa, 1}, true, nil
}
func (c *saasConnector) Syntax(n string) (ldapfilter.Syntax, bool) {
	if n == "instancetype" {
		return ldapfilter.SynInt32, true
	}
	return ldapfilter.SynString, true
}
func (c *saasConnector) CanonicalAttr(n string) (string, error) { return n, nil }
func (c *saasConnector) Classify(context.Context, guid.GUID) (provider.Verdict, error) {
	return provider.Verdict{}, nil
}
func (c *saasConnector) ParseFilter(f *connectorv1.Filter) (ldapfilter.Filter, error) {
	return ldapfilter.ParseFilterAST(f, ldapfilter.NewSchema(ldapfilter.AttrInfo{Name: "cn", Syntax: ldapfilter.SynString}), nil, ldapfilter.Limits{})
}
func (c *saasConnector) ScopedSearch(context.Context, ad.ScopedRequest, func(*ad.Entry) error) (ad.ScopedResult, error) {
	c.reads.Add(1)
	return ad.ScopedResult{}, nil
}

// saasProv is the connector's write.Provider. Its Classify has another signature than the read
// source's, hence a type of its own. A write that gets past the identity check reaches one of these
// three methods, and each counts.
type saasProv struct{ *saasConnector }

// saasRightsDir is the rights facet's directory. VerifyConnection refuses a request that names another
// connection before it reads anything, so no method of it is ever reached; the embedded nil interface
// panics loudly if one is.
type saasRightsDir struct{ provider.RightsDirectory }

// RightsDirectory makes saasProv a provider.RightsSource: without the facet VerifyConnection answers
// CAPABILITY_UNSUPPORTED before it looks at the connection id, and the test would prove nothing.
func (saasProv) RightsDirectory() provider.RightsDirectory { return saasRightsDir{} }

func (saasProv) Kind() connectorv1.ProviderKind { return connectorv1.ProviderKind_PROVIDER_KIND_AD }
func (p saasProv) Classify(context.Context, guid.GUID, []guid.GUID) (provider.Verdict, error) {
	p.plans.Add(1)
	return provider.Verdict{}, nil
}
func (p saasProv) Anchors(context.Context, guid.GUID) (provider.Anchors, error) {
	p.plans.Add(1)
	return provider.Anchors{}, nil
}
func (p saasProv) PropertyGuard(context.Context) (provider.PropertyGuard, error) {
	p.plans.Add(1)
	return nil, errors.New("none")
}

type saasNopBase struct{}

func (saasNopBase) Append(string, []write.Mark) error { return nil }

func (c *saasConnector) binding(t *testing.T) fleet.Binding {
	t.Helper()
	gate, err := write.NewGateBook(saasNopBase{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	svc, err := service.New(saasProv{c}, service.Deps{Gate: gate, Epoch: rights.NewEpochState(nil, nil, nil), ConnectionID: c.conn})
	if err != nil {
		t.Fatal(err)
	}
	b, err := connectorbind.TunnelBinding(svc.Server())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func saasIdent(b byte) *connectorv1.DirectoryIdentity {
	return &connectorv1.DirectoryIdentity{Identity: &connectorv1.DirectoryIdentity_AdForest{AdForest: &connectorv1.AdForestIdentity{
		ForestRootNcGuid: &connectorv1.Guid{Value: bytes.Repeat([]byte{b}, 16)}}}}
}

// saasCell is the saas cell in-process: one fleet listener and hub, one database, two tenants.
type saasCell struct {
	db         *store.DB
	conns      *connection.Registry
	hub        *gateway.Hub
	src        *client.TunnelSource
	addr       string
	srvCA      fleettest.Authority
	caA, caB   fleettest.Authority
	tidA, tidB tenant.ID
	a, b       *saasConnector
}

func (c *saasCell) dial(t *testing.T, cert tls.Certificate) *grpc.ClientConn {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(c.srvCA.Cert)
	cc, err := grpc.NewClient(c.addr, grpc.WithTransportCredentials(credentials.NewTLS(
		&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, ServerName: "localhost", Certificates: []tls.Certificate{cert}})))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

// runComponent opens the tunnel as the connector (tid, comp) and runs the component Mux that serves b.
func (c *saasCell) runComponent(ctx context.Context, t *testing.T, ca fleettest.Authority, tid tenant.ID, comp string, b fleet.Binding) {
	t.Helper()
	cc := c.dial(t, ca.ClientCert(t, tid, comp))
	rctx, stop := context.WithCancel(ctx)
	st, err := tunnelbind.Open(rctx, cc)
	if err != nil {
		stop()
		t.Fatalf("open tunnel: %v", err)
	}
	m, err := fleet.NewMux(fleet.MuxConfig{Role: fleet.RoleComponent, Identity: fleet.Identity{Tenant: tid, Kind: fleet.KindConnector, ComponentID: comp}, Binding: b, Transport: st})
	if err != nil {
		stop()
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = m.Run(rctx) }()
	t.Cleanup(func() { stop(); m.Close(); <-done })
}

// waitHub waits until the hub holds the component's tunnel: a call on it is no longer UNAVAILABLE.
func (c *saasCell) waitHub(ctx context.Context, t *testing.T, tid tenant.ID, comp string) {
	t.Helper()
	saasWaitFor(t, "the tunnel attaches to the hub", func() bool {
		_, err := connectorv1.NewConnectorClient(c.hub.Conn(tid, comp)).Describe(ctx, &connectorv1.DescribeRequest{})
		return status.Code(err) != codes.Unavailable
	})
}

func saasConnection(ctx context.Context, t *testing.T, conns *connection.Registry, tid tenant.ID, name string) connection.ID {
	t.Helper()
	cn, err := conns.Create(ctx, tid, connection.New{Kind: connection.KindADForest, DisplayName: name,
		CredentialID: connection.CredentialID(tenant.New().String()), Transport: connection.TransportLDAPS})
	if err != nil {
		t.Fatalf("create connection: %v", err)
	}
	return cn.ID
}

// saasComponent is the fixture for what no product code writes yet (remote enrolment): the connector's
// component row, enrolled, and the active component binding of the connection to it. It runs as the
// application role under the tenant's row-level security, as the product would.
func saasComponent(ctx context.Context, t *testing.T, db *store.DB, tid tenant.ID, comp string, conn connection.ID) {
	t.Helper()
	err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`INSERT INTO public.components (tenant_id, id, kind, name) VALUES ($1::uuid, $2::uuid, 'connector', 'remote connector')`, []any{tid.String(), comp}},
			{`UPDATE public.components SET state = 'enrolled', cert_serial = 'ab12' WHERE tenant_id = $1::uuid AND id = $2::uuid`, []any{tid.String(), comp}},
			{`INSERT INTO public.connector_bindings (tenant_id, connection_id, target, component_id) VALUES ($1::uuid, $2::uuid, 'component', $3::uuid)`, []any{tid.String(), string(conn), comp}},
		} {
			if _, err := tx.Exec(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("seed component: %v", err)
	}
}

// rowsOf is every row tenant tid owns in the connection tables, as text, in a fixed order.
func rowsOf(ctx context.Context, t *testing.T, db *store.DB, tid tenant.ID) string {
	t.Helper()
	var out string
	err := db.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(string_agg(r, '|' ORDER BY r), '') FROM (
			SELECT 'connections ' || to_jsonb(c)::text AS r FROM public.connections c
			UNION ALL SELECT 'bindings ' || to_jsonb(b)::text FROM public.connector_bindings b
			UNION ALL SELECT 'components ' || to_jsonb(k)::text FROM public.components k) x`).Scan(&out)
	})
	if err != nil {
		t.Fatalf("snapshot rows: %v", err)
	}
	if out == "" {
		t.Fatal("the tenant owns no rows: the snapshot proves nothing")
	}
	return out
}

func newSaasCell(ctx context.Context, t *testing.T, srv *storetest.Server) *saasCell {
	t.Helper()
	d := srv.NewMigratedDatabase(t)
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	c := &saasCell{db: db, conns: connection.NewRegistry(db), hub: gateway.NewHub(),
		tidA: tenanttest.Seed(t, d.ExecOwner, "A"), tidB: tenanttest.Seed(t, d.ExecOwner, "B"),
		srvCA: fleettest.NewAuthority(t, "installation server CA"), caA: fleettest.NewAuthority(t, "tenant A client CA"), caB: fleettest.NewAuthority(t, "tenant B client CA")}
	c.a = &saasConnector{ident: saasIdent(0xa1), dn: "CN=user,DC=a1,DC=test"}
	c.b = &saasConnector{ident: saasIdent(0xb2), dn: "CN=user,DC=b2,DC=test"}

	if c.src, err = client.NewTunnelSource(c.conns, c.conns, c.hub); err != nil {
		t.Fatal(err)
	}
	// The fleet listener of the cell: one gateway, each tenant's own CA, the one service over the one hub.
	bd, err := server.FleetBindings()
	if err != nil {
		t.Fatal(err)
	}
	svc, err := server.NewFleetService(&fleetsql.Enroller{},
		server.TunnelDeps{Hub: c.hub, Bindings: bd, Reporter: &fleetsql.TunnelReporter{DB: db, Audit: &saasSink{}}})
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.NewGateway(gateway.Config{Methods: fleettest.Methods(fleetv1.Fleet_ServiceDesc), Components: &fleettest.Components{}, Recheck: 50 * time.Millisecond,
		CAs: fleettest.CAs{c.tidA: {c.caA.Cert}, c.tidB: {c.caB.Cert}}})
	if err != nil {
		t.Fatal(err)
	}
	pool := gateway.NewCAIndex([]*x509.Certificate{c.caA.Cert, c.caB.Cert}) // the listener trusts every tenant's CA
	gs, err := gw.NewServer(c.srvCA.ServerCert(t), func() *gateway.CAIndex { return pool }, func(r grpc.ServiceRegistrar) {
		fleetv1.RegisterFleetServer(r, svc)
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = gs.Serve(l) }()
	t.Cleanup(gs.Stop)
	c.addr = l.Addr().String()

	// Each tenant: a connection, its remote connector's component row and binding, and the connector
	// dialled in with a certificate of that tenant's own CA.
	connA := saasConnection(ctx, t, c.conns, c.tidA, "tenant A forest")
	connB := saasConnection(ctx, t, c.conns, c.tidB, "tenant B forest")
	c.a.conn, c.b.conn = string(connA), string(connB)
	saasComponent(ctx, t, db, c.tidA, saasCompA, connA)
	saasComponent(ctx, t, db, c.tidB, saasCompB, connB)
	c.runComponent(ctx, t, c.caA, c.tidA, saasCompA, c.a.binding(t))
	c.runComponent(ctx, t, c.caB, c.tidB, saasCompB, c.b.binding(t))
	c.waitHub(ctx, t, c.tidA, saasCompA)
	c.waitHub(ctx, t, c.tidB, saasCompB)
	return c
}

func (c *saasCell) ctxOf(ctx context.Context, tid tenant.ID) context.Context {
	return authctx.WithTenant(ctx, tid.String())
}

func ref(conn string, ident *connectorv1.DirectoryIdentity) *connectorv1.ConnectionRef {
	return &connectorv1.ConnectionRef{ConnectionId: conn, DirectoryIdentity: ident}
}

func readReq(r *connectorv1.ConnectionRef) *connectorv1.ReadRequest {
	return &connectorv1.ReadRequest{Connection: r, Guid: provider.GUIDToWire(saasObj), Attributes: []string{"cn"}}
}

// readOnce calls Read and returns the header text and the error that ended the stream.
func readOnce(ctx context.Context, cc grpc.ClientConnInterface, req *connectorv1.ReadRequest) (string, error) {
	st, err := connectorv1.NewConnectorClient(cc).Read(ctx, req)
	if err != nil {
		return "", err
	}
	var hdr string
	for {
		m, err := st.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return hdr, nil
			}
			return hdr, err
		}
		if h := m.GetHeader(); h != nil {
			hdr = h.GetEntry().String()
		}
	}
}

func writeTarget() *connectorv1.WriteTarget {
	return &connectorv1.WriteTarget{Object: provider.GUIDToWire(saasObj)}
}

// refusedAsInvalid fails unless err is the connector's own refusal of the request (InvalidArgument, which
// carries the identity mismatch and the bound-connection refusals). UNAVAILABLE would mean the call
// never reached a connector, which proves nothing about the connector.
func refusedAsInvalid(t *testing.T, what string, err error) {
	t.Helper()
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("%s: %v, want the connector's InvalidArgument refusal", what, err)
	}
}

func TestSaaSTwoTenantsTwoRemoteConnectorsCannotCrossTenants(t *testing.T) {
	// The manifest under test: the saas cell serves Entra from its embedded connector, no AD, and
	// provisions tenants. AD is reachable only through a remote connector, which is what this test composes.
	m := profile.SaaS()
	caps := capability.NewSet(m.Capabilities...)
	if m.Name != "saas" || caps.Enabled(capability.DirectoryAD) || !caps.Enabled(capability.DirectoryEntra) || !caps.Enabled(capability.TenantProvisioning) {
		t.Fatalf("the saas manifest is not the multi-tenant, Entra-only cell: %+v", m)
	}
	for _, p := range m.Processes {
		if slices.Contains(p.Providers, profile.ProviderAD) {
			t.Fatalf("process %q embeds AD in the saas cell", p.Binary)
		}
	}

	storetest.EachVersion(t, func(t *testing.T, srv *storetest.Server) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		t.Cleanup(cancel)
		c := newSaasCell(ctx, t, srv)
		ctxA, ctxB := c.ctxOf(ctx, c.tidA), c.ctxOf(ctx, c.tidB)
		connA, connB := c.a.conn, c.b.conn
		viaA := c.hub.Conn(c.tidA, saasCompA)

		// The positive controls: each connector serves its own tenant's own connection, so a refusal
		// below is the isolation and not a dead tunnel.
		if hdr, err := readOnce(ctx, viaA, readReq(ref(connA, c.a.ident))); err != nil || !strings.Contains(hdr, "dc=a1") && !strings.Contains(hdr, "DC=a1") {
			t.Fatalf("A's own read through A's tunnel: %q, %v", hdr, err)
		}
		if hdr, err := readOnce(ctx, c.hub.Conn(c.tidB, saasCompB), readReq(ref(connB, c.b.ident))); err != nil || !strings.Contains(strings.ToLower(hdr), "dc=b2") {
			t.Fatalf("B's own read through B's tunnel: %q, %v", hdr, err)
		}
		// Reads were served once each.
		if c.a.reads.Load() != 1 || c.b.reads.Load() != 1 {
			t.Fatalf("control reads: A %d, B %d, want 1 each", c.a.reads.Load(), c.b.reads.Load())
		}
		c.a.reads.Store(0)
		c.b.reads.Store(0)
		rowsB := rowsOf(ctx, t, c.db, c.tidB)

		t.Run("1 A's connector certificate can neither read nor write B's connection", func(t *testing.T) {
			// A read and the three writes (Plan, Apply, and the verification that gates writes) that name B's
			// connection and B's directory, sent through A's tunnel: A's connector refuses each.
			_, err := readOnce(ctx, viaA, readReq(ref(connB, c.b.ident)))
			refusedAsInvalid(t, "read naming B", err)
			_, err = connectorv1.NewConnectorClient(viaA).Plan(ctx, &connectorv1.PlanRequest{Connection: ref(connB, c.b.ident), Target: writeTarget()})
			refusedAsInvalid(t, "plan naming B", err)
			_, err = connectorv1.NewConnectorClient(viaA).Apply(ctx, &connectorv1.ApplyRequest{Connection: ref(connB, c.b.ident), Target: writeTarget()})
			refusedAsInvalid(t, "apply naming B", err)
			vs, err := connectorv1.NewConnectorClient(viaA).VerifyConnection(ctx, &connectorv1.VerifyConnectionRequest{Connection: ref(connB, c.a.ident)})
			if err == nil {
				_, err = vs.Recv()
			}
			refusedAsInvalid(t, "verify naming B's connection", err)

			// B's connection id on its own, with A's identity, is refused by the server before any tunnel
			// is chosen: the connection is resolved under A's tenant, where it does not exist.
			if _, err := c.src.Connector(ctxA, connB); !errors.Is(err, client.ErrReadConnection) {
				t.Fatalf("A's context naming B's connection: %v, want ErrReadConnection", err)
			}
			if _, err := c.src.Connector(ctxB, connA); !errors.Is(err, client.ErrReadConnection) {
				t.Fatalf("B's context naming A's connection: %v, want ErrReadConnection", err)
			}
			// A's component id is nothing in B's tenant: the hub is keyed by tenant and component.
			_, err = readOnce(ctx, c.hub.Conn(c.tidB, saasCompA), readReq(ref(connB, c.b.ident)))
			if status.Code(err) != codes.Unavailable {
				t.Fatalf("B's tenant with A's component id: %v, want UNAVAILABLE", err)
			}

			// A's tenant session cannot see or touch B's rows: the same tables, under A's row-level security.
			err = c.db.WithTenant(ctx, c.tidA, func(ctx context.Context, tx store.Tx) error {
				var n int
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.connections WHERE tenant_id = $1::uuid`, c.tidB.String()).Scan(&n); err != nil {
					return err
				}
				if n != 0 {
					t.Errorf("A's session reads %d of B's connections", n)
				}
				tag, err := tx.Exec(ctx, `UPDATE public.connections SET display_name = 'taken over' WHERE tenant_id = $1::uuid`, c.tidB.String())
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 0 {
					t.Errorf("A's session updated %d of B's connections", tag.RowsAffected())
				}
				tag, err = tx.Exec(ctx, `UPDATE public.connector_bindings SET priority = priority + 1 WHERE tenant_id = $1::uuid`, c.tidB.String())
				if err != nil {
					return err
				}
				if tag.RowsAffected() != 0 {
					t.Errorf("A's session updated %d of B's bindings", tag.RowsAffected())
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}

			// A certificate of A's CA whose name says tenant B reaches no tunnel (TestTenantBoundToIssuer's
			// case, on the composed cell), and so attaches nothing to B.
			bad := c.caA.ClientCert(t, c.tidB, saasCompB)
			s, err := c.dial(t, bad).NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, "/activediq.fleet.v1.Fleet/Tunnel")
			if err == nil {
				err = s.RecvMsg(new(fleetv1.TunnelFrame))
			}
			if status.Code(err) != codes.Unauthenticated {
				t.Fatalf("A's CA minting a certificate for tenant B: %v, want Unauthenticated", err)
			}

			if c.b.reads.Load() != 0 || c.b.plans.Load() != 0 {
				t.Fatalf("B's connector was reached: %d reads, %d write steps", c.b.reads.Load(), c.b.plans.Load())
			}
			if c.a.reads.Load() != 0 || c.a.plans.Load() != 0 {
				t.Fatalf("A's connector served a request that named B: %d reads, %d write steps", c.a.reads.Load(), c.a.plans.Load())
			}
			if got := rowsOf(ctx, t, c.db, c.tidB); got != rowsB {
				t.Fatalf("B's rows changed:\nbefore %s\nafter  %s", rowsB, got)
			}
		})

		t.Run("2 a message body that names B on A's certificate acts as A or is refused", func(t *testing.T) {
			// The tenant is never a field of the contract (common.proto), so the only ways a body can name B are
			// B's connection and B's directory, refused above, and a field the contract does not know. An
			// unknown field carrying B's tenant id, with A's own connection, is ignored: the call is served as A.
			req := readReq(ref(connA, c.a.ident))
			req.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 9999, protowire.BytesType), c.tidB.String()))
			hdr, err := readOnce(ctx, viaA, req)
			if err != nil || !strings.Contains(strings.ToLower(hdr), "dc=a1") || strings.Contains(strings.ToLower(hdr), "dc=b2") {
				t.Fatalf("a body naming B's tenant on A's certificate: %q, %v, want A's own answer", hdr, err)
			}
			if c.a.reads.Load() != 1 || c.b.reads.Load() != 0 {
				t.Fatalf("who served: A %d, B %d, want A once and B never", c.a.reads.Load(), c.b.reads.Load())
			}
			// Naming B's connection with A's identity is served by A's connector, from A's directory: it is
			// never B's data. (The server refuses it earlier, in TunnelSource, as proved above.)
			hdr, err = readOnce(ctx, viaA, readReq(ref(connB, c.a.ident)))
			if err == nil && !strings.Contains(strings.ToLower(hdr), "dc=a1") {
				t.Fatalf("B's connection id on A's certificate answered with %q, want A's directory or a refusal", hdr)
			}
			if c.b.reads.Load() != 0 {
				t.Fatal("B's connector served a request that arrived on A's certificate")
			}
			if got := rowsOf(ctx, t, c.db, c.tidB); got != rowsB {
				t.Fatalf("B's rows changed:\nbefore %s\nafter  %s", rowsB, got)
			}
		})

		t.Run("2b a message that A's certificate sends, whose body names B, is refused", func(t *testing.T) {
			// TM-TB6-T3's attacker holds A's certificate and writes frames of his own on a tunnel of A's
			// tenant, bypassing A's Mux. He opens a component-to-server call on a Connector method (the
			// contract binds the connector as the callee, never the caller) with a body that names B's
			// connection and B's directory. The server must close the call PERMISSION_DENIED and attach
			// nothing to B.
			c.a.reads.Store(0)
			c.b.reads.Store(0)
			const hostile = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
			cc := c.dial(t, c.caA.ClientCert(t, c.tidA, hostile))
			s, err := cc.NewStream(ctx, &grpc.StreamDesc{ClientStreams: true, ServerStreams: true}, "/activediq.fleet.v1.Fleet/Tunnel")
			if err != nil {
				t.Fatalf("open the hostile tunnel: %v", err)
			}
			body, err := proto.Marshal(readReq(ref(connB, c.b.ident)))
			if err != nil {
				t.Fatal(err)
			}
			const callID = 2 // even: opened by the component side
			for _, f := range []*fleetv1.TunnelFrame{
				{CallId: callID, Body: &fleetv1.TunnelFrame_Open{Open: &fleetv1.CallOpen{Method: connectorv1.Connector_Read_FullMethodName}}},
				{CallId: callID, Body: &fleetv1.TunnelFrame_Data{Data: &fleetv1.CallData{Payload: body}}},
				{CallId: callID, Body: &fleetv1.TunnelFrame_HalfClose{HalfClose: &fleetv1.CallHalfClose{}}},
			} {
				if err := s.SendMsg(f); err != nil {
					break // the server may already have closed the tunnel; the answer is read below
				}
			}
			var closed *fleetv1.CallClose
			var recvErr error
			for closed == nil {
				var fr fleetv1.TunnelFrame
				if recvErr = s.RecvMsg(&fr); recvErr != nil {
					break
				}
				if fr.GetCallId() == callID && fr.GetClose() != nil {
					closed = fr.GetClose()
				}
			}
			switch {
			case closed != nil:
				if codes.Code(closed.GetStatusCode()) != codes.PermissionDenied {
					t.Fatalf("a Connector call opened by A's certificate closed with code %d (%q), want PERMISSION_DENIED", closed.GetStatusCode(), closed.GetStatusMessage())
				}
			case status.Code(recvErr) == codes.PermissionDenied:
				// the server ended the tunnel itself with the same refusal
			default:
				t.Fatalf("a Connector call opened by A's certificate ended with %v and no refusal", recvErr)
			}

			// Nothing attached to or reached B, and B's data is as it was.
			if c.b.reads.Load() != 0 || c.b.plans.Load() != 0 || c.a.reads.Load() != 0 {
				t.Fatalf("a connector served the hostile message: A reads %d, B reads %d, B write steps %d", c.a.reads.Load(), c.b.reads.Load(), c.b.plans.Load())
			}
			if _, err := connectorv1.NewConnectorClient(c.hub.Conn(c.tidB, hostile)).Describe(ctx, &connectorv1.DescribeRequest{}); status.Code(err) != codes.Unavailable {
				t.Fatalf("the hostile component id is reachable in B's tenant: %v", err)
			}
			if hdr, err := readOnce(ctx, c.hub.Conn(c.tidB, saasCompB), readReq(ref(connB, c.b.ident))); err != nil || !strings.Contains(strings.ToLower(hdr), "dc=b2") {
				t.Fatalf("B's own connector no longer answers B after the hostile tunnel: %q, %v", hdr, err)
			}
			c.b.reads.Store(0)
			if got := rowsOf(ctx, t, c.db, c.tidB); got != rowsB {
				t.Fatalf("B's rows changed:\nbefore %s\nafter  %s", rowsB, got)
			}
		})
	})
}

// productGraphNewCallers returns the non-test Go files under root, outside the graph package itself and
// outside internal/connector/credential (the one product resolver, T-1493), that reference graph.New
// (call, method value or dot-import): any other path would choose a tenant's Entra credential unseen. It parses the
// imports, so an alias or a reformatted call is still found.
func productGraphNewCallers(root string) ([]string, error) {
	const graphPath = "github.com/skenzeriq/activediq/internal/connector/graph"
	var found []string
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || rel == "internal/connector/graph" || rel == "internal/connector/credential") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil // a file that does not parse cannot be built either
		}
		local, dot := "", false
		for _, im := range f.Imports {
			if im.Path.Value == `"`+graphPath+`"` {
				local = "graph"
				if im.Name != nil {
					local = im.Name.Name
				}
				dot = local == "."
			}
		}
		if local == "" || local == "_" {
			return nil
		}
		if dot { // a dot-import hides the qualifier; refuse the file outright
			found = append(found, rel)
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			// any reference to graph.New: a call, or a method value such as f := graph.New
			if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == "New" {
				if id, ok := sel.X.(*ast.Ident); ok && id.Name == local && !slices.Contains(found, rel) {
					found = append(found, rel)
				}
			}
			return true
		})
		return nil
	})
	return found, err
}

// TestSaaSEntraTripwireSeesProductCallers is the control of the tripwire below: a tree with a product
// caller of graph.New is reported, an aliased import too, and graph's own package and tests are not.
func TestSaaSEntraTripwireSeesProductCallers(t *testing.T) {
	root := t.TempDir()
	write := func(rel, src string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const imp = "github.com/skenzeriq/activediq/internal/connector/graph"
	write("internal/jobs/entra.go", "package jobs\nimport g \""+imp+"\"\nfunc f() { _, _ = g.New(g.Config{}) }\n")
	write("internal/connector/graph/own.go", "package graph\nfunc New() {}\n")
	write("internal/jobs/entra_test.go", "package jobs\nimport \""+imp+"\"\nfunc f() { _, _ = graph.New(graph.Config{}) }\n")
	write("internal/jobs/other.go", "package jobs\nimport \""+imp+"\"\nfunc f() { _ = graph.CodeOf(nil) }\n")
	write("internal/connector/credential/resolve.go", "package credential\nimport \""+imp+"\"\nfunc f() { _, _ = graph.New(graph.Config{}) }\n")
	write("internal/jobs/mv.go", "package jobs\nimport \""+imp+"\"\nvar f = graph.New\n")
	write("internal/jobs/dot.go", "package jobs\nimport . \""+imp+"\"\nfunc f() { _, _ = New(Config{}) }\n")
	got, err := productGraphNewCallers(root)
	slices.Sort(got)
	if want := []string{"internal/jobs/dot.go", "internal/jobs/entra.go", "internal/jobs/mv.go"}; err != nil || !slices.Equal(got, want) {
		t.Fatalf("callers = %v, %v, want %v", got, err, want)
	}
}

// saasEntra is one tenant's Entra application: its own certificate, registered with its own fake Graph.
type saasEntra struct {
	cred graph.Credential
	srv  *graphtest.Server
}

func (e saasEntra) thumbprint() string {
	h := sha256.Sum256(e.cred.Cert.Raw)
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func newSaasEntra(t *testing.T, tenantID, clientID, spID string) saasEntra {
	t.Helper()
	cred := graphtest.NewCredential(t)
	tn := &graphtest.Tenant{TenantID: tenantID, ClientID: clientID, SPID: spID, AppObjectID: "44444444-4444-4444-8444-444444444444",
		ServicePrincipals: map[string]graph.ServicePrincipal{spID: {ID: spID, AppID: clientID, DisplayName: "activeDIQ"}}}
	return saasEntra{cred: cred, srv: graphtest.New(t, tn, cred)}
}

// entraCredID is the DM-11 row each tenant's Entra connection uses in this test.
const entraCredID credential.ID = "entra-cert"

// entraJob is a tenant's job that calls Graph: it takes the tenant from its context, never from its
// arguments, gets its client from the product resolver and reads its own service principal.
func entraJob(ctx context.Context, res credential.Resolver) error {
	g, err := res.Graph(ctx, entraCredID)
	if err != nil {
		return err
	}
	_, err = g.OwnServicePrincipal(ctx)
	return err
}

func TestSaaSEntraJobAuthenticatesWithItsOwnTenantsCertificate(t *testing.T) {
	// Tripwire (security review of T-1465, closed by T-1493): the only product caller of graph.New is
	// the credential resolver. A second one would choose a tenant's certificate where this test does
	// not look.
	callers, err := productGraphNewCallers("../../..")
	if err != nil {
		t.Fatalf("scan for product callers of graph.New: %v", err)
	}
	if len(callers) != 0 {
		t.Fatalf("product code outside internal/connector/credential references graph.New (%v): "+
			"it bypasses the per-tenant credential resolver (T-1493) this test proves", callers)
	}
	tidA, tidB := tenant.New(), tenant.New()
	entraA := newSaasEntra(t, "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa", "aaaaaaaa-2222-4222-8222-aaaaaaaaaaaa", "aaaaaaaa-3333-4333-8333-aaaaaaaaaaaa")
	entraB := newSaasEntra(t, "bbbbbbbb-1111-4111-8111-bbbbbbbbbbbb", "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb", "bbbbbbbb-3333-4333-8333-bbbbbbbbbbbb")
	if entraA.thumbprint() == entraB.thumbprint() {
		t.Fatal("the two tenants share a certificate")
	}
	src := &credentialtest.Source{}
	apps := map[tenant.ID]saasEntra{tidA: entraA, tidB: entraB}
	for tid, app := range apps {
		c := app.srv.Config(app.cred)
		src.Put(entraCredID, credential.Entra{Tenant: tid, EntraTID: c.TenantID, ClientID: c.ClientID, Cert: app.cred.Cert, Key: app.cred.Key})
	}
	// The resolver is the product one; only the fake's URL and trust (transport) come from the test.
	creds := credential.Resolver{Source: src, Transport: func(tid tenant.ID) graph.Config {
		c := apps[tid].srv.Config(apps[tid].cred)
		c.TenantID, c.ClientID, c.Credential = "", "", graph.Credential{}
		return c
	}}
	ctx := context.Background()

	// A's job authenticates with A's certificate; B's endpoint is never contacted.
	if err := entraJob(authctx.WithTenant(ctx, tidA.String()), creds); err != nil {
		t.Fatalf("A's job: %v", err)
	}
	if got := entraA.srv.Presented(); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return s != entraA.thumbprint() }) {
		t.Fatalf("the client-assertion thumbprints A's Entra saw = %v, want only A's certificate %s", got, entraA.thumbprint())
	}
	if slices.Contains(entraA.srv.Presented(), entraB.thumbprint()) {
		t.Fatal("A's job authenticated with B's Entra certificate")
	}
	if tok, calls := entraB.srv.Calls(); tok != 0 || calls != 0 || len(entraB.srv.Presented()) != 0 {
		t.Fatalf("A's job reached B's Entra application: %d token calls, %d Graph calls", tok, calls)
	}
	if _, calls := entraA.srv.Calls(); calls == 0 {
		t.Fatal("A's job made no Graph call: the thumbprint check proves nothing")
	}

	// B's job: B's certificate, and A's endpoint sees no further assertion.
	seenA := len(entraA.srv.Presented())
	if err := entraJob(authctx.WithTenant(ctx, tidB.String()), creds); err != nil {
		t.Fatalf("B's job: %v", err)
	}
	if got := entraB.srv.Presented(); len(got) == 0 || slices.ContainsFunc(got, func(s string) bool { return s != entraB.thumbprint() }) {
		t.Fatalf("the thumbprints B's Entra saw = %v, want only B's certificate", got)
	}
	if len(entraA.srv.Presented()) != seenA {
		t.Fatal("B's job reached A's Entra application")
	}

	// A job that does not carry a tenant, or carries one with no Entra application, gets no credential.
	if err := entraJob(ctx, creds); err == nil {
		t.Fatal("a job with no tenant obtained an Entra credential")
	}
	if err := entraJob(authctx.WithTenant(ctx, tenant.New().String()), creds); err == nil {
		t.Fatal("a job of an unknown tenant obtained an Entra credential")
	}

	// The control that makes the thumbprint check mean something: were A's job given B's certificate,
	// A's Entra refuses it and the recorded thumbprint is B's, which this test reports as the failure.
	wrong := entraA.srv.Config(entraB.cred)
	g, err := graph.New(wrong)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.OwnServicePrincipal(ctx); graph.CodeOf(err) != graph.CodeBindFailed {
		t.Fatalf("A's Entra accepted B's certificate: %v", err)
	}
	if !slices.Contains(entraA.srv.Presented(), entraB.thumbprint()) {
		t.Fatal("the fake did not record the thumbprint of the certificate it was shown")
	}
}
