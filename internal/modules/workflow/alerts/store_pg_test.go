package alerts

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

type sink struct{ events []audit.Event }

func (s *sink) Append(_ context.Context, _ dbstore.Tx, e audit.Event) error {
	s.events = append(s.events, e)
	return nil
}

func (s *sink) count(k audit.Kind) (n int) {
	for _, e := range s.events {
		if e.Kind == k {
			n++
		}
	}
	return n
}

// Raise, replay, party-filtered reads, own-row acknowledge, tenant isolation and settings (AC-58, 59, 63,
// 65, 66, 68).
func TestRaiseReadAcknowledge(t *testing.T) {
	storetest.EachVersion(t, raiseReadAcknowledge)
}

func raiseReadAcknowledge(t *testing.T, server *storetest.Server) {
	ctx := context.Background()
	d := server.NewMigratedDatabase(t)
	a, b := tenanttest.Seed(t, d.ExecOwner, "A"), tenanttest.Seed(t, d.ExecOwner, "B")
	db, err := dbstore.Open(ctx, dbstore.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	must := func(tid tenant.ID, f func(context.Context, dbstore.Tx) error) {
		t.Helper()
		if err := db.WithTenant(ctx, tid, f); err != nil {
			t.Fatal(err)
		}
	}
	id := func() string { return tenanttest.NewID(t).String() }
	requester, other, request, op := id(), id(), id(), id()
	must(a, func(ctx context.Context, tx dbstore.Tx) error {
		for _, acc := range []string{requester, other} {
			if _, err := tx.Exec(ctx, `INSERT INTO public.authn_accounts (tenant_id, id, kind, display_name, created_by) VALUES ($1::uuid, $2::uuid, 'local', 'x', 'system')`, a.String(), acc); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
  VALUES ($1::uuid, $2::uuid, 'test.action', 1, 'workflow', $3, 'human', 'awaiting_approval')`, a.String(), op, requester); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.workflow_settings (tenant_id, workflow_enabled) VALUES ($1::uuid, true)`, a.String()); err != nil {
			return err
		}
		_, _, err := store.Create(ctx, tx, a.String(), store.NewRequest{ID: request, OperationID: op, ActionID: "test.action",
			RequesterID: requester, DefinitionID: "builtin", DefinitionVersion: 1})
		return err
	})
	log := &sink{}
	raiser := Raiser{Holders: rbac.Owners{}, Audit: log, AdminPermission: "workflow.admin", NewID: id}
	closed := Closed{RequestID: request, Operation: operation.OpPartiallySucceeded, Approved: true, Items: Counts{Failed: 3, Succeeded: 17, Total: 20}}
	raise := func(ctx context.Context, tx dbstore.Tx) error { return raiser.OnClosed(ctx, tx, a, closed) }

	// Switched off: no row, one suppressed event (AC-66).
	must(a, func(ctx context.Context, tx dbstore.Tx) error {
		return SetSettings(ctx, tx, log, id(), a.String(), requester, Settings{false, true}, true)
	})
	must(a, raise)
	v := requests.Viewer{Tenant: a.String(), Principal: requester}
	must(a, func(ctx context.Context, tx dbstore.Tx) error {
		if n, err := Attention(ctx, tx, v); err != nil || n != 0 {
			t.Errorf("alerts off: attention %d %v", n, err)
		}
		return nil
	})
	if log.count(KindSuppressed) != 1 {
		t.Fatalf("suppressed events: %d", log.count(KindSuppressed))
	}
	must(a, func(ctx context.Context, tx dbstore.Tx) error {
		return SetSettings(ctx, tx, log, id(), a.String(), requester, Settings{true, true}, false) // widening needs no step-up
	})
	err = db.WithTenant(ctx, a, func(ctx context.Context, tx dbstore.Tx) error {
		return SetSettings(ctx, tx, log, id(), a.String(), requester, Settings{true, false}, false)
	})
	if !errors.Is(err, ErrStepUp) || log.count(KindSettingsChanged) != 2 {
		t.Fatalf("reduction without step-up: %v, %d changes", err, log.count(KindSettingsChanged))
	}

	// A raise and its replay: one row, one raised event.
	must(a, raise)
	must(a, raise)
	if log.count(KindRaised) != 1 {
		t.Fatalf("raised events: %d", log.count(KindRaised))
	}
	must(a, func(ctx context.Context, tx dbstore.Tx) error {
		if narrow, withheld, err := ForRequest(ctx, tx, v, request, false); err != nil || !withheld || narrow.Counts != (Counts{}) {
			t.Errorf("narrow scope: %+v %v %v", narrow.Counts, withheld, err)
		}
		got, _, err := ForRequest(ctx, tx, v, request, true)
		if err != nil || got.Class != ItemFailed || got.Counts != closed.Items {
			t.Errorf("alert: %+v %v", got, err)
		}
		stranger := requests.Viewer{Tenant: a.String(), Principal: other}
		if err := Acknowledge(ctx, tx, log, id(), stranger, request); !errors.Is(err, ErrNoAlert) {
			t.Errorf("acknowledge by a non-recipient: %v", err)
		}
		for range 2 {
			if err := Acknowledge(ctx, tx, log, id(), v, request); err != nil {
				return err
			}
		}
		if n, err := Attention(ctx, tx, v); err != nil || n != 0 {
			t.Errorf("after acknowledge: %d %v", n, err)
		}
		return nil
	})
	if log.count(KindAcknowledged) != 1 {
		t.Errorf("acknowledged events: %d", log.count(KindAcknowledged))
	}
	// The other tenant sees nothing, even with the same ids.
	must(b, func(ctx context.Context, tx dbstore.Tx) error {
		if _, _, err := ForRequest(ctx, tx, requests.Viewer{Tenant: b.String(), Principal: requester, Admin: true}, request, true); !errors.Is(err, ErrNoAlert) {
			t.Errorf("second tenant: %v", err)
		}
		return nil
	})
}
