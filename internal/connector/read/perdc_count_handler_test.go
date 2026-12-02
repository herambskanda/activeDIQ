package read_test

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

const (
	cntConn   = "c0c0c0c0-0000-4000-8000-000000000001"
	cntTenant = "33333333-3333-4333-8333-333333333333"
	// the UUID text of the forest-root GUID bytes in handler_test.go's ident ("0123456789abcdef")
	cntForest = "30313233-3435-3637-3839-616263646566"
)

type cntConns struct{}

func (cntConns) Get(context.Context, tenant.ID, connection.ID) (connection.Connection, error) {
	return connection.Connection{ID: cntConn, Kind: connection.KindADForest, State: connection.StateActive, DirectoryIdentity: cntForest}, nil
}

type cntSource struct{ c connectorv1.ConnectorClient }

func (s cntSource) Connector(context.Context, string) (connectorv1.ConnectorClient, error) {
	return s.c, nil
}

func countThrough(t *testing.T, d *detailing) int {
	t.Helper()
	src := cntSource{start(t, d)}
	tr, err := client.NewGRPCPerDCTransport(src)
	if err != nil {
		t.Fatal(err)
	}
	r, err := client.NewConnectorPerDC(cntConns{}, tr, client.PerDCConfig{Describe: src})
	if err != nil {
		t.Fatal(err)
	}
	nc, err := authz.ParseObjectID(domGUID)
	if err != nil {
		t.Fatal(err)
	}
	cn, err := authz.ParseObjectID(cntConn)
	if err != nil {
		t.Fatal(err)
	}
	n, err := r.DCsInScope(authority.WithTenant(context.Background(), cntTenant), cn, nc, report.ScopeAll)
	if err != nil {
		t.Fatal(err)
	}
	if r.Reads() != 0 {
		t.Fatalf("%d ReadPerDC calls while counting", r.Reads())
	}
	return n
}

// T-2552 AC-2: the count the run's read cap is estimated from comes through the real connector handler's
// Describe. Two DCs over 10 candidates is 20 reads, over a cap of 19 (AC-41) and before any ReadPerDC.
func TestDCsInScopeThroughRealHandlerFeedsTheCap(t *testing.T) {
	n := countThrough(t, newDetailing())
	if n != 2 {
		t.Fatalf("DCs in scope = %d, want 2", n)
	}
	if reads := report.PerDCReads(10, uint64(n)); reads != 20 || reads <= 19 {
		t.Fatalf("estimate = %d, want 20 (> cap 19)", reads)
	}
}

// The handler listing no DC counts 0: the run must refuse that (T-2552 AC-1), so the count stays honest.
func TestDCsInScopeThroughRealHandlerWithNoDCs(t *testing.T) {
	d := newDetailing()
	d.dcs = []provider.DC{}
	if n := countThrough(t, d); n != 0 {
		t.Fatalf("DCs in scope = %d, want 0", n)
	}
}
