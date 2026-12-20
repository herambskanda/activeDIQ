package workflow

import (
	"context"
	"fmt"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/definitions"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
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

// A source with 20 items of which 3 failed is retried as a new Request held for approval over those 3
// items, linked to the source; the source and its 20 items are left as they were.
func TestRetryFailedItemsRegates(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		r := newRig(t, s)
		source := r.request(r.a, "test.action", "normal", alice, bob)
		for n := range 20 {
			state := "succeeded"
			if n == 2 || n == 9 || n == 14 {
				state = "failed"
			}
			r.item(source, n, state, authority.TargetRef{GUID: fmt.Sprintf("g%02d", n), Class: "user"},
				operation.StepPlan{Target: authority.TargetRef{GUID: fmt.Sprintf("g%02d", n), Class: "user"}, Kind: "test"})
		}
		var srcOp string
		r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
			return tx.QueryRow(ctx, `SELECT operation_id::text FROM public.workflow_requests WHERE id = $1::uuid`, source).Scan(&srcOp)
		})
		var failed int
		r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.operation_items WHERE operation_id = $1::uuid AND state = 'failed'`, srcOp).Scan(&failed)
		})
		if failed != 3 {
			t.Fatalf("fixture has %d failed items, want 3", failed)
		}
		published := func(context.Context, tenant.ID) (bool, []definitions.Published, error) {
			return true, []definitions.Published{gateDef("a", 1, nil)}, nil
		}
		log := &syncLog{}
		op, err := holdResubmission(r, &Gate{published: published, audit: log}, source, srcOp)
		if err != nil {
			t.Fatalf("OnHeld: %v", err)
		}
		var state, previous string
		var n int
		r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) OVER (), state, previous_request_id::text FROM public.workflow_requests WHERE operation_id = $1::uuid`, op).Scan(&n, &state, &previous)
		})
		if n != 1 || previous != source || state == string(requests.StateCancelled) || state == string(requests.StateApproved) {
			t.Errorf("Requests %d, state %s, previous %s; want 1 held Request linked to %s", n, state, previous, source)
		}
		var items string
		for _, e := range log.events {
			if e.Kind == kindRetried && e.Outcome == audit.Success {
				for _, d := range e.Details {
					if d.Key == "items" {
						items = d.Value
					}
				}
			}
		}
		if items != "3" {
			t.Errorf("retried audit items = %q, want 3", items)
		}
		var kept int
		r.must(r.a, func(ctx context.Context, tx dbstore.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM public.operation_items WHERE operation_id = $1::uuid`, srcOp).Scan(&kept)
		})
		if kept != 20 {
			t.Errorf("the source has %d items after the retry, want 20", kept)
		}
	})
}
