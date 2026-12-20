package workflow

import (
	"context"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// holdResubmission runs the gate's Route and OnHeld for a resubmission of source, in one transaction.
func holdResubmission(r *rig, g *Gate, source, retryOf string) (op string, err error) {
	op = tenanttest.NewID(r.t).String()
	r.exec(r.a, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
  VALUES ($1::uuid, $2::uuid, 'test.action', 1, 'workflow', $3, 'human', 'planned')`, r.a.String(), op, alice)
	route, err := g.Route(context.Background(), operation.PlanSummary{Tenant: r.a, Operation: op, Items: 3, LinkRef: source,
		HoldReason: operation.HoldLinkedRequest, Action: operation.Descriptor{ID: "test.action"}})
	if err != nil || route.Kind != operation.RouteHold {
		r.t.Fatalf("Route = %+v, %v; want a hold", route, err)
	}
	err = r.db.WithTenant(context.Background(), r.a, func(ctx context.Context, tx dbstore.Tx) error {
		return g.OnHeld(ctx, tx, operation.HeldOperation{Tenant: r.a, Operation: op, Action: "test.action", PlanHash: planHash, LinkRef: source, RetryOf: retryOf, Items: 3,
			Hold: operation.HoldLinkedRequest, Chain: authority.Chain{Requester: authority.Principal{ID: alice, Kind: authority.Human}}}, route.Ref)
	})
	return op, err
}

func opened(r *rig, op string) (n int) {
	r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM public.workflow_requests WHERE operation_id = $1::uuid`, op).Scan(&n)
	})
	return n
}

// The audit of a resubmission is written in the hold transaction: if it cannot be written, no Request is
// opened, so nothing approvable is left without its record.
func TestGateAuditsResubmissionInHoldTransaction(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		source := r.request(r.a, "test.action", "normal", alice, bob)
		published := func(context.Context, tenant.ID) (bool, []definitions.Published, error) {
			return true, []definitions.Published{gateDef("a", 1, nil)}, nil
		}
		log := &syncLog{failOn: kindResubmitted}
		op, err := holdResubmission(r, &Gate{published: published, audit: log}, source, "")
		if err == nil {
			t.Fatal("OnHeld succeeded although the audit write failed")
		}
		if n := opened(r, op); n != 0 {
			t.Errorf("%d Requests opened for an unaudited resubmission", n)
		}
		if _, err := holdResubmission(r, &Gate{published: published}, source, ""); err == nil {
			t.Error("OnHeld succeeded without an audit sink")
		}
		ok := &syncLog{}
		op, err = holdResubmission(r, &Gate{published: published, audit: ok}, source, "")
		if err != nil {
			t.Fatalf("OnHeld: %v", err)
		}
		if n := opened(r, op); n != 1 || !ok.has(kindResubmitted, audit.Success, "") {
			t.Errorf("Requests %d, audited %v; want 1 and true", n, ok.has(kindResubmitted, audit.Success, ""))
		}
	})
}

// A retry's hold is audited as a retry, not as a resubmission, in the same transaction as its Request.
func TestGateAuditsRetryInHoldTransaction(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		source := r.request(r.a, "test.action", "normal", alice, bob)
		published := func(context.Context, tenant.ID) (bool, []definitions.Published, error) {
			return true, []definitions.Published{gateDef("a", 1, nil)}, nil
		}
		ok := &syncLog{}
		op, err := holdResubmission(r, &Gate{published: published, audit: ok}, source, tenanttest.NewID(t).String())
		if err != nil {
			t.Fatalf("OnHeld: %v", err)
		}
		if n := opened(r, op); n != 1 || !ok.has(kindRetried, audit.Success, "") || ok.has(kindResubmitted, audit.Success, "") {
			t.Errorf("Requests %d, retried %v, resubmitted %v; want 1, true, false", n, ok.has(kindRetried, audit.Success, ""), ok.has(kindResubmitted, audit.Success, ""))
		}
	})
}
