package closer

import (
	"context"
	"errors"
	"math"
	"os"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/alerts"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

type noMail struct{}

func (noMail) EnqueueEach(context.Context, dbstore.Tx, delivery.NewDelivery, []string, authority.Chain) error {
	return nil
}

func (noMail) EnqueueEachNotSent(context.Context, dbstore.Tx, delivery.NewDelivery, []string, authority.Chain, string) error {
	return nil
}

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

type events struct {
	list []chain.Envelope
	err  error
}

func (e *events) ReadAfter(_ context.Context, _ dbstore.Tx, _ tenant.ID, seq uint64, limit int) ([]chain.Envelope, uint64, error) {
	var head uint64
	var out []chain.Envelope
	for _, v := range e.list {
		head = max(head, v.Seq)
		if seq < math.MaxInt64 && v.Seq > seq && len(out) < limit {
			out = append(out, v)
		}
	}
	if seq < math.MaxInt64 && e.err != nil {
		return nil, 0, e.err
	}
	return out, head, nil
}

type statuses map[string]operation.Status

func (s statuses) StatusOf(_ context.Context, _ tenant.ID, op string) (operation.Status, error) {
	return s[op], nil
}

type failingAlerts struct{ alerts.Closer }

func (f failingAlerts) OnClosed(ctx context.Context, tx dbstore.Tx, t tenant.ID, c alerts.Closed) error {
	if err := f.Closer.OnClosed(ctx, tx, t, c); err != nil {
		return err
	}
	return errors.New("fault after the alert insert")
}

// request_close_consumer_idempotent_replay, rollback_leaves_nothing, on_replan_failed,
// lost_cursor_sweeps_open, ignores_non_terminal_cancel and stall_alerts (K7).
func TestConsumer(t *testing.T) { storetest.EachVersion(t, consumer) }

func consumer(t *testing.T, server *storetest.Server) {
	ctx := context.Background()
	d := server.NewMigratedDatabase(t)
	ten := tenanttest.Seed(t, d.ExecOwner, "A")
	db, err := dbstore.Open(ctx, dbstore.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	must := func(f func(context.Context, dbstore.Tx) error) {
		t.Helper()
		if err := db.WithTenant(ctx, ten, f); err != nil {
			t.Fatal(err)
		}
	}
	id := func() string { return tenanttest.NewID(t).String() }
	requester, approver := id(), id()
	must(func(ctx context.Context, tx dbstore.Tx) error {
		for _, acc := range []string{requester, approver} {
			if _, err := tx.Exec(ctx, `INSERT INTO public.authn_accounts (tenant_id, id, kind, display_name, created_by) VALUES ($1::uuid, $2::uuid, 'local', 'x', 'system')`, ten.String(), acc); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO public.workflow_settings (tenant_id, workflow_enabled) VALUES ($1::uuid, true)`, ten.String())
		return err
	})
	// open makes an approved-or-not Request in state in_approval and returns it with its operation.
	open := func(approved bool) (request, op string) {
		t.Helper()
		request, op = id(), id()
		must(func(ctx context.Context, tx dbstore.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
  VALUES ($1::uuid, $2::uuid, 'test.action', 1, 'workflow', $3, 'human', 'awaiting_approval')`, ten.String(), op, requester); err != nil {
				return err
			}
			if _, _, err := store.Create(ctx, tx, ten.String(), store.NewRequest{ID: request, OperationID: op, ActionID: "test.action",
				RequesterID: requester, DefinitionID: "builtin", DefinitionVersion: 1}); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE public.workflow_requests SET state = 'in_approval' WHERE id = $1::uuid`, request); err != nil {
				return err
			}
			if !approved {
				return nil
			}
			_, err := tx.Exec(ctx, `INSERT INTO public.workflow_approval_decisions (tenant_id, id, request_id, stage, decider, decision)
  VALUES ($1::uuid, $2::uuid, $3::uuid, 0, $4, 'approve')`, ten.String(), id(), request, approver)
			return err
		})
		return request, op
	}
	row := func(request string) (state, outcome, closeReason string, outcomes, alerted int) {
		t.Helper()
		must(func(ctx context.Context, tx dbstore.Tx) error {
			return tx.QueryRow(ctx, `SELECT state, coalesce(outcome, ''), coalesce(close_reason, ''),
  (SELECT count(*) FROM public.workflow_request_outcomes o WHERE o.request_id = r.id),
  (SELECT count(*) FROM public.workflow_failure_alerts a WHERE a.request_id = r.id)
  FROM public.workflow_requests r WHERE r.id = $1::uuid`, request).Scan(&state, &outcome, &closeReason, &outcomes, &alerted)
		})
		return
	}
	cursorAt := func() (last int64) {
		t.Helper()
		must(func(ctx context.Context, tx dbstore.Tx) error {
			return tx.QueryRow(ctx, `SELECT coalesce(last_seq, -1) FROM public.workflow_request_close_cursors`).Scan(&last)
		})
		return
	}

	log := &sink{}
	ev := &events{list: []chain.Envelope{{Seq: 1, Kind: "unrelated"}}}
	st := statuses{}
	raiser := alerts.Raiser{Holders: rbac.Owners{}, Audit: log, AdminPermission: "workflow.admin", NewID: id,
		Mail: alerts.Mail{Deliveries: noMail{}}}
	c := &Consumer{DB: db, Events: ev, Status: st, Alerts: raiser, Audit: log}
	run := func() {
		t.Helper()
		if err := c.Run(ctx, ten); err != nil {
			t.Fatal(err)
		}
	}

	// A lost cursor sweeps the open Requests and continues from the head.
	swept, sweptOp := open(false)
	st[sweptOp] = operation.Status{State: operation.OpCancelled}
	run()
	if s, _, _, n, a := row(swept); s != "cancelled" || n != 1 || a != 0 {
		t.Fatalf("swept = %s, %d outcomes, %d alerts", s, n, a)
	}
	if got := cursorAt(); got != 1 {
		t.Fatalf("cursor after sweep = %d", got)
	}

	// The re-plan at the final decision fails: closed failed with close_reason, alerted once.
	req, op := open(true)
	st[op] = operation.Status{State: operation.OpPlanFailed}
	ev.list = append(ev.list, chain.Envelope{Seq: 2, Kind: string(operation.KindOperationCompleted), Operation: op})

	// A fault after the alert insert leaves nothing behind.
	c.Alerts = failingAlerts{raiser}
	if err := c.Run(ctx, ten); err == nil {
		t.Fatal("want the fault")
	}
	if s, _, _, n, a := row(req); s != "in_approval" || n != 0 || a != 0 || cursorAt() != 1 {
		t.Fatalf("after fault: %s, %d outcomes, %d alerts, cursor %d", s, n, a, cursorAt())
	}
	c.Alerts = raiser
	log.events = nil
	run()
	check := func() {
		t.Helper()
		// FR-34: the requester and the approver are each told, once.
		if s, o, why, n, a := row(req); s != "closed" || o != "failed" || why != "plan_failed" || n != 1 || a != 2 {
			t.Fatalf("closed = %s %s %q, %d outcomes, %d alerts", s, o, why, n, a)
		}
		must(func(ctx context.Context, tx dbstore.Tx) error {
			var both int
			err := tx.QueryRow(ctx, `SELECT count(DISTINCT recipient_account_id) FROM public.workflow_failure_alerts
  WHERE request_id = $1::uuid AND recipient_account_id::text = ANY($2::text[])`, req, []string{requester, approver}).Scan(&both)
			if err == nil && both != 2 {
				t.Fatalf("recipients: %d of requester and approver", both)
			}
			return err
		})
		if log.count(KindClosed) != 1 || log.count(alerts.KindRaised) != 1 {
			t.Fatalf("closed events %d, raised %d", log.count(KindClosed), log.count(alerts.KindRaised))
		}
	}
	check()
	must(func(ctx context.Context, tx dbstore.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.workflow_request_close_cursors SET last_seq = 1`)
		return err
	})
	run()
	check()

	// A cancel request that has not ended the operation moves nothing.
	running, runningOp := open(true)
	st[runningOp] = operation.Status{State: operation.OpAwaitingApproval}
	ev.list = append(ev.list, chain.Envelope{Seq: 3, Kind: string(operation.KindOperationCancelled), Operation: runningOp})
	run()
	if s, _, _, n, _ := row(running); s != "in_approval" || n != 0 || cursorAt() != 3 {
		t.Fatalf("non-terminal cancel: %s, %d outcomes, cursor %d", s, n, cursorAt())
	}

	// A rejected operation ends its Request, with no alert.
	refused, refusedOp := open(false)
	st[refusedOp] = operation.Status{State: operation.OpRejected}
	ev.list = append(ev.list, chain.Envelope{Seq: 4, Kind: string(operation.KindOperationRejected), Operation: refusedOp})
	run()
	if s, o, _, n, a := row(refused); s != "rejected" || o != "" || n != 1 || a != 0 {
		t.Fatalf("rejected = %s %q, %d outcomes, %d alerts", s, o, n, a)
	}

	// An approval of an earlier plan revision is spent: the Request does not close as an approved one.
	spent, spentOp := open(true)
	must(func(ctx context.Context, tx dbstore.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE public.workflow_requests SET plan_revision = 2 WHERE id = $1::uuid`, spent)
		return err
	})
	st[spentOp] = operation.Status{State: operation.OpPlanFailed}
	ev.list = append(ev.list, chain.Envelope{Seq: 5, Kind: string(operation.KindOperationCompleted), Operation: spentOp})
	run()
	if s, _, why, _, a := row(spent); s != "closed" || why != "" || a != 0 {
		t.Fatalf("spent approval: %s %q, %d alerts", s, why, a)
	}

	// Five failures at one position raise one stall event and the cursor stays; a success clears it.
	ev.list, ev.err = append(ev.list, chain.Envelope{Seq: 6, Kind: "unrelated"}), errors.New("poison")
	for range 7 {
		if err := c.Run(ctx, ten); err == nil {
			t.Fatal("want the poison")
		}
	}
	if log.count(KindStalled) != 1 || cursorAt() != 5 {
		t.Fatalf("stalled %d, cursor %d", log.count(KindStalled), cursorAt())
	}
	ev.err = nil
	run()
	if cursorAt() != 6 {
		t.Fatalf("cursor after recovery = %d", cursorAt())
	}
}
