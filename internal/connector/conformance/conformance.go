// Package conformance is the provider conformance suite of connector-contract §9 (fitness profile
// P3, the transport half). A Target is a running connector plus the transport it is reached over;
// Run drives every case through the generated Connector client against the Samba lab, so the same
// case runs under the embedded transport (connector/service in process) and the remote one (a
// connector dialling out through a fleet tunnel over mTLS). A case that passes under one transport
// and fails under the other is a transport defect, and the failure names the target.
//
// The package ports the §9.1 S cases (CC-DESC-01 to 07, CC-SCH-01). The other §9 sections are
// ported by their own tickets (see the porting table in the P3 note of T-1463).
//
// It is test support: it fails, never skips, when the lab is unreachable (testlab.Load), and a
// product package may not import it (policy.TestSupport).
package conformance

import (
	"context"
	"fmt"
	"google.golang.org/grpc"
	"slices"
	"strings"
	"testing"
	"time"

	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

// Endpoint is what a Target needs to boot one connector against the lab: the connection it is bound
// to, the DC address list (the lab proxy, so a case can take the DC away), and the Kerberos identity.
type Endpoint struct {
	ConnectionID string
	Servers      []string // host:port of the LDAPS endpoint
	ServerName   string   // TLS and SPN host name of the DC
	CAFile       string   // PEM of the lab CA
	Principal    string   // keytab identity (sAMAccountName)
	Realm        string
	KeytabFile   string
	KDCs         []string
	WorkDir      string // a fresh directory for the connector's enrolment and data
}

// Client is the read half of the Connector service that the suite calls. It is narrower than the
// generated client on purpose: the suite never plans or applies a write, so it holds no type that can.
type Client interface {
	Describe(ctx context.Context, in *connectorv1.DescribeRequest, opts ...grpc.CallOption) (*connectorv1.DescribeResponse, error)
	DescribeSchema(ctx context.Context, in *connectorv1.DescribeSchemaRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.DescribeSchemaResponse], error)
}

// NewClient is the Client over a connection to a Connector service. It calls the two read methods
// by their full names and does not use the generated client, which carries the write RPCs.
func NewClient(cc grpc.ClientConnInterface) Client { return readClient{cc} }

type readClient struct{ cc grpc.ClientConnInterface }

func (r readClient) Describe(ctx context.Context, in *connectorv1.DescribeRequest, opts ...grpc.CallOption) (*connectorv1.DescribeResponse, error) {
	out := new(connectorv1.DescribeResponse)
	if err := r.cc.Invoke(ctx, connectorv1.Connector_Describe_FullMethodName, in, out, append([]grpc.CallOption{grpc.StaticMethod()}, opts...)...); err != nil {
		return nil, err
	}
	return out, nil
}

var describeSchemaStream = &grpc.StreamDesc{StreamName: "DescribeSchema", ServerStreams: true}

func (r readClient) DescribeSchema(ctx context.Context, in *connectorv1.DescribeSchemaRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[connectorv1.DescribeSchemaResponse], error) {
	stream, err := r.cc.NewStream(ctx, describeSchemaStream, connectorv1.Connector_DescribeSchema_FullMethodName, append([]grpc.CallOption{grpc.StaticMethod()}, opts...)...)
	if err != nil {
		return nil, err
	}
	x := &grpc.GenericClientStream[connectorv1.DescribeSchemaRequest, connectorv1.DescribeSchemaResponse]{ClientStream: stream}
	if err := x.ClientStream.SendMsg(in); err != nil {
		return nil, err
	}
	if err := x.ClientStream.CloseSend(); err != nil {
		return nil, err
	}
	return x, nil
}

// Target is one connector under one transport.
type Target interface {
	// Name is the transport's name in test output: "embedded" or "remote".
	Name() string
	// Start boots a connector for ep and returns the client of its Connector service. It registers
	// its own cleanup on t and fails t when the connector does not come up.
	Start(t testing.TB, ep Endpoint) Client
	// CarriesErrorDetail reports whether the transport delivers the ConnectorError detail of a failed
	// call (contract §7, CC-ERR-01). When it does not, a case classifies the failure on the gRPC code
	// that the contract's table maps the error to, and says so in its output. A target must answer true
	// as soon as its transport carries the detail: the cases then require it.
	CarriesErrorDetail() bool
}

// Result is the outcome of one case under one target.
type Result struct {
	Target string
	ID     string
	Err    error
}

func (r Result) String() string {
	if r.Err == nil {
		return fmt.Sprintf("%s/%s: pass", r.Target, r.ID)
	}
	return fmt.Sprintf("%s/%s: %v", r.Target, r.ID, r.Err)
}

// A caseDef is one row of §9.
type caseDef struct {
	id  string
	run func(ctx context.Context, c *Case) error
}

// Case is the world a case runs in.
type Case struct {
	Lab    *Lab
	Target Target
	tb     testing.TB
	main   Client
}

// Main is the target's connector over the intact lab, started once per run and shared by the cases
// that do not need to change the directory's reachability.
func (c *Case) Main() Client {
	if c.main == nil {
		c.main = c.Target.Start(c.tb, c.Lab.Endpoint(c.tb, c.Lab.Servers()))
	}
	return c.main
}

// Fresh starts one more connector of the target over servers (a proxy the case controls).
func (c *Case) Fresh(servers []string) Client {
	return c.Target.Start(c.tb, c.Lab.Endpoint(c.tb, servers))
}

// Conn is the connection reference the lab's connector is bound to.
func (c *Case) Conn() *connectorv1.ConnectionRef { return c.Lab.ConnRef() }

// IDs lists the ported cases in §9 order.
func IDs() []string {
	out := make([]string, 0, len(cases))
	for _, d := range cases {
		out = append(out, d.id)
	}
	return out
}

const caseTimeout = 5 * time.Minute

// Run runs every ported case against tg as the subtests "<target>/<case>". It fails, never skips, when
// the lab is not up.
func Run(t *testing.T, tg Target) {
	t.Helper()
	lab := LoadLab(t)
	c := &Case{Lab: lab, Target: tg, tb: t}
	for _, d := range cases {
		t.Run(tg.Name()+"/"+d.id, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), caseTimeout)
			defer cancel()
			if err := d.run(ctx, c); err != nil {
				t.Errorf("conformance target %q case %s: %v", tg.Name(), d.id, err)
			}
		})
	}
}

// Check runs the ported cases (only ids when given) like Run but returns the outcomes instead of
// failing t, so a test can assert that a broken transport is caught and named.
func Check(t testing.TB, tg Target, ids ...string) []Result {
	t.Helper()
	lab := LoadLab(t)
	c := &Case{Lab: lab, Target: tg, tb: t}
	var out []Result
	for _, d := range cases {
		if len(ids) > 0 && !slices.Contains(ids, d.id) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), caseTimeout)
		out = append(out, Result{Target: tg.Name(), ID: d.id, Err: d.run(ctx, c)})
		cancel()
	}
	return out
}

// verdict collects every mismatch of a case, so one run reports all of them.
type verdict struct{ msgs []string }

func (v *verdict) Errorf(format string, a ...any) { v.msgs = append(v.msgs, fmt.Sprintf(format, a...)) }

func (v *verdict) err() error {
	if len(v.msgs) == 0 {
		return nil
	}
	return fmt.Errorf("%s", strings.Join(v.msgs, "; "))
}

var cases = []caseDef{
	{"CC-DESC-01", descIdentityAndOperations},
	{"CC-DESC-02", descTopology},
	{"CC-DESC-03", descDCFacts},
	{"CC-DESC-04", descWrongIdentity},
	{"CC-DESC-05", descNoDCReachable},
	{"CC-DESC-06", descFeatures},
	{"CC-DESC-07", descLimits},
	{"CC-SCH-01", schemaStream},
}
