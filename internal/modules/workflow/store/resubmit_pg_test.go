package store

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// child seeds an operation and a Request that resubmits previous, returning the Request id.
func (e *env) child(tid tenant.ID, previous string) (string, error) {
	e.t.Helper()
	op, id := tenanttest.NewID(e.t).String(), tenanttest.NewID(e.t).String()
	return id, e.in(tid, func(ctx context.Context, tx dbstore.Tx) error {
		const ins = `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
  VALUES ($1::uuid, $2::uuid, 'test.action', 1, 'console', 'req', 'human', 'awaiting_approval')`
		if _, err := tx.Exec(ctx, ins, tid.String(), op); err != nil {
			return err
		}
		_, _, err := Create(ctx, tx, tid.String(), NewRequest{ID: id, OperationID: op, ActionID: "test.action", RequesterID: "req",
			DefinitionID: "builtin", DefinitionVersion: 1, PreviousRequestID: previous})
		return err
	})
}

// A resubmission records the Request it came from; one source has one live child, and a cancelled child
// frees it. The link cannot reach across tenants.
func TestResubmissionLink(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		e.setSwitch(e.b, true)
		src := e.request(e.a, "req", "a1")
		first, err := e.child(e.a, src)
		if err != nil {
			t.Fatalf("first resubmission: %v", err)
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			got, found, err := LiveChild(ctx, tx, e.a.String(), src)
			if err != nil || !found || got != first {
				t.Errorf("LiveChild = %q, %v, %v; want %q", got, found, err, first)
			}
			r, err := scanRequest(tx.QueryRow(ctx, `SELECT `+requestCols+` FROM public.workflow_requests r WHERE r.id = $1::uuid`, first))
			if err != nil || r.PreviousRequestID != src {
				t.Errorf("previous = %q, %v; want %q", r.PreviousRequestID, err, src)
			}
			return nil
		})
		if _, err := e.child(e.a, src); !errors.Is(err, ErrLiveChild) {
			t.Fatalf("second live child: %v", err)
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			if err := MoveTo(ctx, tx, e.a.String(), Move{ID: first, Version: 1, To: requests.StateInApproval, Stage: 1}); err != nil {
				return err
			}
			return MoveTo(ctx, tx, e.a.String(), Move{ID: first, Version: 2, To: requests.StateCancelled, Stage: 1})
		})
		if _, err := e.child(e.a, src); err != nil {
			t.Fatalf("after the first child was cancelled: %v", err)
		}
		if _, err := e.child(e.b, src); err == nil {
			t.Error("a Request of another tenant linked to this source must be refused")
		}
	})
}
