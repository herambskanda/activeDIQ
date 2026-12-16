package write

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/connector/provider"
	"github.com/skenzeriq/activediq/internal/directory/client"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	connectorv1 "github.com/skenzeriq/activediq/internal/proto/activediq/connector/v1"
)

type scConns struct{}

func (scConns) Get(_ context.Context, _ tenant.ID, id connection.ID) (connection.Connection, error) {
	return connection.Connection{ID: id, Kind: connection.KindADForest}, nil
}

type scCorr struct{ at time.Time }

func (c scCorr) CorrelationsFor(context.Context, tenant.ID, inventory.Ref) (inventory.Correlations, error) {
	return inventory.Correlations{EvaluatedAt: c.at}, nil
}

type scDes struct{}

func (scDes) DesignationsFor(context.Context, tenant.ID, inventory.ConnectionID, []inventory.GUID) ([]inventory.GUID, error) {
	return nil, nil
}

type scLinks struct{}

func (scLinks) Confirmed(context.Context, tenant.ID, connection.ID, connection.NCGUID, connection.ID) (bool, error) {
	return false, nil
}
func (scLinks) HasHybridLink(context.Context, tenant.ID, connection.ID) (bool, error) {
	return false, nil
}

type scOv struct{}

func (scOv) Tier0OverrideInForce(context.Context, tenant.ID, connection.ID) (*connection.Tier0Override, error) {
	return nil, nil
}

// a restore never reads the parent source (only a move does), but the builder refuses a nil one
type scParents struct{}

func (scParents) ParentOf(context.Context, tenant.ID, inventory.Ref) (inventory.GUID, bool, error) {
	return "", false, nil
}

func (scLinks) LinkedPeersStored(context.Context, tenant.ID, inventory.ConnectionID) (bool, error) {
	return false, nil
}

type scRev struct{}

func (scRev) Tier0Revision(context.Context, tenant.ID) (uint64, error) { return 7, nil }

// T-1644 contract test: the Tier0Context the server builds for a restore of a deleted user is accepted by
// the connector's handler (statements for the deleted target and the new parent), and Plan reaches
// ClassifyDeleted. The test fails if either statement is missing.
func TestServerBuiltContextReachesClassifyDeleted(t *testing.T) {
	tid, err := tenant.Parse("6f1c2a40-0000-4000-8000-0000000000ee")
	if err != nil {
		t.Fatal(err)
	}
	b, err := client.NewTier0Builder(client.Tier0Sources{Tenant: tid, Connections: scConns{}, Correlations: scCorr{at: t0time},
		Designations: scDes{}, HybridLinks: scLinks{}, Peers: scLinks{}, Overrides: scOv{}, Revision: scRev{}, Parents: scParents{}, Now: func() time.Time { return t0time }})
	if err != nil {
		t.Fatal(err)
	}
	const conn = "6f1c2a40-0000-4000-8000-0000000000a1"
	attrs := []step.Attr{{Name: client.AttrNewParent, Values: []string{oP2.String()}}, {Name: client.AttrNewParentNC, Values: []string{oNC.String()}},
		{Name: client.AttrRDN, Values: []string{"Back"}}}
	t0, err := b.Build(context.Background(), client.StagePlan, client.WriteOp{DigestKind: client.DigestObjectRestore,
		Target: authority.TargetRef{Connection: conn, GUID: oT.String(), NC: authority.NamingContextID(oNC.String())}, Attrs: attrs})
	if err != nil {
		t.Fatal(err)
	}

	r := newObjRig(t)
	r.dir.bin, r.dir.deleted[oT] = true, true
	called := false
	p := objProv{fakeProv: r.prov, dir: r.dir, cd: func() (provider.Verdict, error) { called = true; return provider.Verdict{}, nil }}
	r.h.prov, r.h.ext = p, p
	ch := &connectorv1.WriteChange{Change: &connectorv1.WriteChange_ObjectRestore{ObjectRestore: &connectorv1.ObjectRestore{
		NewParent: &connectorv1.WriteTarget{Object: toWire(oP2), NcGuid: toWire(oNC)}, RdnValue: "Back"}}}
	q := planReq(oT, t0.Context)
	q.Kind, q.Change, q.Target = connectorv1.WriteKind_WRITE_KIND_OBJECT_RESTORE, ch, objTarget(oT)
	if _, err := r.h.Plan(context.Background(), q); err != nil {
		t.Fatalf("plan: %v", err)
	}
	if !called {
		t.Fatal("Plan did not reach ClassifyDeleted")
	}
}
