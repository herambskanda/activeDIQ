package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/settings"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

type env struct {
	t   *testing.T
	db  *dbstore.DB
	a   tenant.ID
	b   tenant.ID
	log []settings.Event
	mu  sync.Mutex
}

func setup(t *testing.T, s *storetest.Server) *env {
	t.Helper()
	d := s.NewMigratedDatabase(t)
	e := &env{t: t}
	e.a, e.b = tenanttest.Seed(t, d.ExecOwner, "A"), tenanttest.Seed(t, d.ExecOwner, "B")
	db, err := dbstore.Open(context.Background(), dbstore.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	e.db = db
	return e
}

func (e *env) in(tid tenant.ID, f func(ctx context.Context, tx dbstore.Tx) error) error {
	e.t.Helper()
	return e.db.WithTenant(context.Background(), tid, f)
}

func (e *env) must(tid tenant.ID, f func(ctx context.Context, tx dbstore.Tx) error) {
	e.t.Helper()
	if err := e.in(tid, f); err != nil {
		e.t.Fatal(err)
	}
}

// settingsStore wires the store the way the module will: an expire that moves the Request to expired
// and an audit sink that records the event, both in the change's own transaction.
func (e *env) settingsStore() SettingsStore {
	return SettingsStore{
		DB: e.db,
		Expire: func(ctx context.Context, tx dbstore.Tx, id, reason string) error {
			var tid string
			if err := tx.QueryRow(ctx, `SELECT tenant_id::text FROM public.workflow_requests WHERE id = $1::uuid`, id).Scan(&tid); err != nil {
				return err
			}
			var ver int
			if err := tx.QueryRow(ctx, `SELECT version FROM public.workflow_requests WHERE id = $1::uuid`, id).Scan(&ver); err != nil {
				return err
			}
			return MoveTo(ctx, tx, tid, Move{ID: id, Version: ver, To: requests.StateExpired, EndReason: reason})
		},
		Audit: func(_ context.Context, _ dbstore.Tx, ev settings.Event) error {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.log = append(e.log, ev)
			return nil
		},
	}
}

type allow struct{}

func (allow) HasWorkflowAdmin(context.Context, settings.Actor) (bool, error) { return true, nil }
func (allow) FreshSession(context.Context, settings.Actor) error             { return nil }

func (e *env) setSwitch(tid tenant.ID, on bool) settings.Result {
	e.t.Helper()
	res, err := settings.SetWorkflowEnabled(context.Background(),
		settings.Deps{Auth: allow{}, StepUp: allow{}, Store: e.settingsStore()},
		settings.Actor{Tenant: tid, Principal: "admin-1", Session: "s1"}, on)
	if err != nil {
		e.t.Fatal(err)
	}
	return res
}

// request seeds an Operation and the Request that wraps it, returning the Request id.
func (e *env) request(tid tenant.ID, requester string, assignees ...string) string {
	e.t.Helper()
	op, id := tenanttest.NewID(e.t).String(), tenanttest.NewID(e.t).String()
	e.must(tid, func(ctx context.Context, tx dbstore.Tx) error {
		const ins = `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
  VALUES ($1::uuid, $2::uuid, 'test.action', 1, 'workflow', $3, 'human', 'awaiting_approval')`
		if _, err := tx.Exec(ctx, ins, tid.String(), op, requester); err != nil {
			return err
		}
		_, _, err := Create(ctx, tx, tid.String(), NewRequest{ID: id, OperationID: op, ActionID: "test.action", RequesterID: requester,
			DefinitionID: "builtin", DefinitionVersion: 1, Priority: "normal", CurrentAssignees: assignees,
			PlanHash: fmt.Sprintf("%064x", 1)})
		return err
	})
	e.must(tid, func(ctx context.Context, tx dbstore.Tx) error {
		return MoveTo(ctx, tx, tid.String(), Move{ID: id, Version: 1, To: requests.StateInApproval, Stage: 1})
	})
	return id
}

func viewer(tid tenant.ID, who string, admin bool) requests.Viewer {
	return requests.Viewer{Tenant: tid.String(), Principal: who, Admin: admin}
}

func ids(p Page) []string {
	var out []string
	for _, r := range p.Items {
		out = append(out, r.ID)
	}
	slices.Sort(out)
	return out
}

// Visibility: the requester, a current and a former assignee and workflow.admin see a Request; anyone
// else gets the same ErrNotFound as for an id that does not exist (FR-25).
func TestPartyVisibility(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		id := e.request(e.a, "req", "appr", "appr2")
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			return SetAssignees(ctx, tx, e.a.String(), id, 2, []string{"appr2"}, nil)
		})
		missing := tenanttest.NewID(t).String()
		for who, wantVisible := range map[string]bool{"req": true, "appr2": true, "appr": true, "stranger": false} {
			e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
				_, err := Get(ctx, tx, viewer(e.a, who, false), id)
				if wantVisible != (err == nil) || (!wantVisible && !errors.Is(err, ErrNotFound)) {
					t.Errorf("%s: Get err = %v, visible want %v", who, err, wantVisible)
				}
				return nil
			})
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			if _, err := Get(ctx, tx, viewer(e.a, "stranger", true), id); err != nil {
				t.Errorf("workflow.admin must see the request: %v", err)
			}
			_, e1 := Get(ctx, tx, viewer(e.a, "stranger", false), id)
			_, e2 := Get(ctx, tx, viewer(e.a, "stranger", false), missing)
			if e1 == nil || e1.Error() != e2.Error() {
				t.Errorf("non-party and missing id must answer identically: %v / %v", e1, e2)
			}
			if _, err := Get(ctx, tx, requests.Viewer{}, id); !errors.Is(err, requests.ErrInvalidViewer) {
				t.Errorf("zero viewer must fail closed: %v", err)
			}
			if _, err := List(ctx, tx, viewer(e.a, "req", false), ListOptions{Box: requests.BoxAll, After: nil, Limit: 10}); !errors.Is(err, requests.ErrForbidden) {
				t.Errorf("all box without workflow.admin: %v", err)
			}
			if _, err := List(ctx, tx, viewer(e.a, "req", false), ListOptions{Box: "nope", After: nil, Limit: 10}); !errors.Is(err, requests.ErrBadBox) {
				t.Errorf("unknown box: %v", err)
			}
			// Boxes and counts. appr is a former assignee only: sees it, but it is not in their to-approve box.
			p, _ := List(ctx, tx, viewer(e.a, "appr", false), ListOptions{Box: requests.BoxToApprove, After: nil, Limit: 10})
			if len(p.Items) != 0 {
				t.Errorf("former assignee to-approve: %v", ids(p))
			}
			p, _ = List(ctx, tx, viewer(e.a, "appr2", false), ListOptions{Box: requests.BoxToApprove, After: nil, Limit: 10})
			if got := ids(p); !slices.Equal(got, []string{id}) {
				t.Errorf("current assignee to-approve: %v", got)
			}
			c, _ := Counts(ctx, tx, viewer(e.a, "req", false))
			if _, hasAll := c[requests.BoxAll]; hasAll || c[requests.BoxMine] != 1 {
				t.Errorf("requester counts: %v", c)
			}
			c, _ = Counts(ctx, tx, viewer(e.a, "x", true))
			if c[requests.BoxAll] != 1 {
				t.Errorf("admin counts: %v", c)
			}
			n, _ := NeedsYou(ctx, tx, viewer(e.a, "appr2", false))
			if !n.Visible || n.Count != 1 || len(n.LinkIDs) != 1 {
				t.Errorf("needs-you: %+v", n)
			}
			return nil
		})
	})
}

// The constant predicates of this package and the requests fragments select the same rows for every
// viewer and box, including keyset paging over more rows than one page.
func TestPredicatesMatchRequestsFragments(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		people := []string{"p1", "p2", "p3"}
		for i := 0; i < 7; i++ {
			e.request(e.a, people[i%3], people[(i+1)%3], people[(i+2)%3])
		}
		viewers := []requests.Viewer{viewer(e.a, "p1", false), viewer(e.a, "p2", false), viewer(e.a, "p3", false),
			viewer(e.a, "nobody", false), viewer(e.a, "nobody", true)}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			for _, v := range viewers {
				for _, box := range []requests.Box{requests.BoxToApprove, requests.BoxMine, requests.BoxAll, requests.BoxAttention} {
					frag, ferr := requests.BoxPredicate(v, box, requests.DefaultColumns, 1)
					var got []string
					var cur *Cursor
					for {
						p, err := List(ctx, tx, v, ListOptions{Box: box, After: cur, Limit: 2})
						if !errors.Is(err, ferr) {
							t.Fatalf("%+v %s: list err %v, fragment err %v", v, box, err, ferr)
						}
						got = append(got, ids(p)...)
						if p.Next == nil {
							break
						}
						cur = p.Next
					}
					if ferr != nil {
						continue
					}
					rows, err := tx.Query(ctx, `SELECT id::text FROM public.workflow_requests WHERE `+frag.SQL, frag.Args...)
					if err != nil {
						t.Fatal(err)
					}
					var want []string
					for rows.Next() {
						var id string
						if err := rows.Scan(&id); err != nil {
							t.Fatal(err)
						}
						want = append(want, id)
					}
					rows.Close()
					slices.Sort(got)
					slices.Sort(want)
					if !slices.Equal(got, want) {
						t.Errorf("%+v %s: store %v, fragment %v", v, box, got, want)
					}
				}
			}
			return nil
		})
	})
}

// Concurrent decisions on one Request serialise on its row: two assignees both land, the same assignee
// twice lands once and the other attempt is ErrAlreadyDecided, and the decision set is consistent.
func TestConcurrentDecisions(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		id := e.request(e.a, "req", "a1", "a2")
		decide := func(who string) error {
			return e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
				_, err := Decide(ctx, tx, viewer(e.a, who, false),
					NewDecision{ID: tenanttest.NewID(t).String(), RequestID: id, Decision: requests.DecisionApprove, PlanHash: fmt.Sprintf("%064x", 1)})
				return err
			})
		}
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for i, who := range []string{"a1", "a1", "a2", "a2"} {
			wg.Add(1)
			go func() { defer wg.Done(); errs[i] = decide(who) }()
		}
		wg.Wait()
		ok, dup := 0, 0
		for _, err := range errs {
			switch {
			case err == nil:
				ok++
			case errors.Is(err, ErrAlreadyDecided):
				dup++
			default:
				t.Errorf("unexpected: %v", err)
			}
		}
		if ok != 2 || dup != 2 {
			t.Fatalf("ok=%d dup=%d, want 2 and 2 (errs %v)", ok, dup, errs)
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			ds, err := Decisions(ctx, tx, viewer(e.a, "req", false), id)
			if err != nil || len(ds) != 2 {
				t.Errorf("decisions: %v %v", ds, err)
			}
			if _, err := Decisions(ctx, tx, viewer(e.a, "stranger", false), id); !errors.Is(err, ErrNotFound) {
				t.Errorf("non-party decisions: %v", err)
			}
			return nil
		})
		// Refusals: requester, stranger (404), reject without a reason, a closed request.
		self := e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			_, err := Decide(ctx, tx, viewer(e.a, "req", false), NewDecision{ID: tenanttest.NewID(t).String(), RequestID: id, Decision: requests.DecisionApprove, PlanHash: fmt.Sprintf("%064x", 1)})
			return err
		})
		if !errors.Is(self, ErrSelfDecision) && !errors.Is(self, ErrNotAssignee) {
			t.Errorf("requester decide: %v", self)
		}
		stranger := e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			_, err := Decide(ctx, tx, viewer(e.a, "stranger", false), NewDecision{ID: tenanttest.NewID(t).String(), RequestID: id, Decision: requests.DecisionApprove, PlanHash: fmt.Sprintf("%064x", 1)})
			return err
		})
		if !errors.Is(stranger, ErrNotFound) {
			t.Errorf("stranger decide: %v", stranger)
		}
		noReason := e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			_, err := Decide(ctx, tx, viewer(e.a, "a1", false), NewDecision{ID: tenanttest.NewID(t).String(), RequestID: id, Decision: requests.DecisionReject, PlanHash: fmt.Sprintf("%064x", 1)})
			return err
		})
		if !errors.Is(noReason, requests.ErrReasonRequired) {
			t.Errorf("reject without reason: %v", noReason)
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			return MoveTo(ctx, tx, e.a.String(), Move{ID: id, Version: 2, To: requests.StateRejected, EndReason: "withdrawn_by_admin"})
		})
		closed := e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			_, err := Decide(ctx, tx, viewer(e.a, "a1", false), NewDecision{ID: tenanttest.NewID(t).String(), RequestID: id, Decision: requests.DecisionApprove, PlanHash: fmt.Sprintf("%064x", 1)})
			return err
		})
		if !errors.Is(closed, ErrNotOpen) {
			t.Errorf("decide on a closed request: %v", closed)
		}
	})
}

// A stale version is a conflict; an edge the state machine refuses is requests.ErrBadTransition.
func TestMoveToIsOptimisticAndChecked(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		id := e.request(e.a, "req", "a1")
		err := e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			return MoveTo(ctx, tx, e.a.String(), Move{ID: id, Version: 1, To: requests.StateApproved})
		})
		if !errors.Is(err, ErrConflict) {
			t.Errorf("stale version: %v", err)
		}
		err = e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			return MoveTo(ctx, tx, e.a.String(), Move{ID: id, Version: 2, To: requests.StateExecuting + "x"})
		})
		if !errors.Is(err, requests.ErrUnknownState) {
			t.Errorf("unknown state: %v", err)
		}
	})
}

// Tenancy: another tenant never reads, decides on or writes into a tenant's Requests, even with the
// same principal ids, and a viewer naming the wrong tenant finds nothing.
func TestTenancy(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		e.setSwitch(e.b, true)
		id := e.request(e.a, "req", "a1")
		e.must(e.b, func(ctx context.Context, tx dbstore.Tx) error {
			for _, v := range []requests.Viewer{viewer(e.b, "req", true), viewer(e.a, "req", true)} {
				if _, err := Get(ctx, tx, v, id); !errors.Is(err, ErrNotFound) {
					t.Errorf("%+v from tenant B's transaction: %v", v, err)
				}
				p, err := List(ctx, tx, v, ListOptions{Box: requests.BoxAll, After: nil, Limit: 10})
				if err != nil || len(p.Items) != 0 {
					t.Errorf("%+v list: %v %v", v, ids(p), err)
				}
			}
			return nil
		})
		err := e.in(e.b, func(ctx context.Context, tx dbstore.Tx) error {
			_, err := Decide(ctx, tx, viewer(e.b, "a1", false), NewDecision{ID: tenanttest.NewID(t).String(), RequestID: id, Decision: requests.DecisionApprove, PlanHash: fmt.Sprintf("%064x", 1)})
			return err
		})
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("decide across tenants: %v", err)
		}
		// A write naming another tenant is refused by row-level security.
		err = e.in(e.b, func(ctx context.Context, tx dbstore.Tx) error {
			_, _, err := Create(ctx, tx, e.a.String(), NewRequest{ID: tenanttest.NewID(t).String(), OperationID: tenanttest.NewID(t).String(),
				ActionID: "test.action", RequesterID: "x", DefinitionID: "builtin", DefinitionVersion: 1})
			return err
		})
		if err == nil {
			t.Error("a Request written for another tenant must be refused")
		}
		// The switch is per tenant.
		e.setSwitch(e.b, false)
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			on, err := shareSwitch(ctx, tx, e.a.String())
			if err != nil || !on {
				t.Errorf("tenant A switch after B's change: %v %v", on, err)
			}
			return nil
		})
	})
}

// With the switch off (or never set) a Request cannot be opened and a decision is refused; Create is
// idempotent per Operation.
func TestSwitchGatesCreateAndDecide(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		op := tenanttest.NewID(t).String()
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO public.operations (tenant_id, id, action_id, action_version, origin, requester_id, requester_kind, state)
  VALUES ($1::uuid, $2::uuid, 'test.action', 1, 'workflow', 'req', 'human', 'awaiting_approval')`, e.a.String(), op)
			return err
		})
		n := NewRequest{ID: tenanttest.NewID(t).String(), OperationID: op, ActionID: "test.action", RequesterID: "req", DefinitionID: "builtin", DefinitionVersion: 1}
		if err := e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			_, _, err := Create(ctx, tx, e.a.String(), n)
			return err
		}); !errors.Is(err, ErrDisabled) {
			t.Fatalf("create with no settings row: %v", err)
		}
		e.setSwitch(e.a, true)
		var first, second string
		var c1, c2 bool
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) (err error) {
			first, c1, err = Create(ctx, tx, e.a.String(), n)
			return err
		})
		n.ID = tenanttest.NewID(t).String()
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) (err error) {
			second, c2, err = Create(ctx, tx, e.a.String(), n)
			return err
		})
		if !c1 || c2 || first != second {
			t.Errorf("create twice for one operation: %s %v / %s %v", first, c1, second, c2)
		}
	})
}

// The switch change: unchanged value writes nothing, switching off drains every open Request through the
// expire hook in the same transaction, a failing audit rolls everything back, and the audit event records
// the direction and the drained count.
func TestSetWorkflowEnabledDrainsAndRollsBack(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		if r := e.setSwitch(e.a, false); r.Changed {
			t.Errorf("off to off must not change: %+v", r)
		}
		if len(e.log) != 0 {
			t.Fatalf("unchanged value wrote an event: %v", e.log)
		}
		e.setSwitch(e.a, true)
		a1, a2 := e.request(e.a, "r1", "x"), e.request(e.a, "r2", "x")
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			return MoveTo(ctx, tx, e.a.String(), Move{ID: a2, Version: 2, To: requests.StateRejected, EndReason: "expired"})
		})
		// A failing audit leaves the switch on and the Request open.
		bad := e.settingsStore()
		bad.Audit = func(context.Context, dbstore.Tx, settings.Event) error { return errors.New("audit down") }
		_, err := settings.SetWorkflowEnabled(context.Background(), settings.Deps{Auth: allow{}, StepUp: allow{}, Store: bad},
			settings.Actor{Tenant: e.a, Principal: "admin-1"}, false)
		if err == nil {
			t.Fatal("audit failure must fail the change")
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			on, _ := shareSwitch(ctx, tx, e.a.String())
			r, err := Get(ctx, tx, viewer(e.a, "r1", false), a1)
			if !on || err != nil || r.State != requests.StateInApproval {
				t.Errorf("rollback left on=%v state=%v err=%v", on, r.State, err)
			}
			return nil
		})
		res := e.setSwitch(e.a, false)
		if !res.Changed || res.Drained != 1 {
			t.Fatalf("switch off: %+v", res)
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			r, _ := Get(ctx, tx, viewer(e.a, "r1", false), a1)
			if r.State != requests.StateExpired || r.EndReason != settings.DrainReason {
				t.Errorf("drained request: %s %s", r.State, r.EndReason)
			}
			st, err := ReadSettings(ctx, tx, viewer(e.a, "admin-1", true))
			if err != nil || st.Enabled || st.ChangedTo == nil || *st.ChangedTo || st.DrainedCount != 1 || st.ChangedBy != "admin-1" {
				t.Errorf("settings: %+v %v", st, err)
			}
			if _, err := ReadSettings(ctx, tx, viewer(e.a, "x", false)); !errors.Is(err, requests.ErrForbidden) {
				t.Errorf("non-admin settings read: %v", err)
			}
			return nil
		})
		last := e.log[len(e.log)-1]
		if last.Kind != settings.AuditKind || last.From != true || last.To != false || last.Drained != 1 {
			t.Errorf("audit event: %+v", last)
		}
	})
}

// Decide takes the switch row before the Request row, the order a switch-off takes them in: while the
// switch is held, a decision waits on it with the Request still free.
func TestDecideLocksTheSwitchBeforeTheRequest(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		id := e.request(e.a, "req", "a1")
		decision := tenanttest.NewID(t).String()
		done := make(chan error, 1)
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT 1 FROM public.workflow_settings FOR UPDATE`); err != nil {
				return err
			}
			go func() {
				done <- e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
					_, err := Decide(ctx, tx, viewer(e.a, "a1", false),
						NewDecision{ID: decision, RequestID: id, Decision: requests.DecisionApprove, PlanHash: fmt.Sprintf("%064x", 1)})
					return err
				})
			}()
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				var waiting int
				if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted`).Scan(&waiting); err != nil {
					return err
				}
				if waiting > 0 {
					break
				}
				if time.Now().After(deadline) {
					return errors.New("the decision never waited on the switch")
				}
			}
			_, err := tx.Exec(ctx, `SELECT 1 FROM public.workflow_requests WHERE id = $1::uuid FOR UPDATE NOWAIT`, id)
			return err
		})
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

// Decisions are append-only for the runtime role: no delete and no update. Comment erasure removes the
// comment and leaves the decision.
func TestDecisionsAreAppendOnly(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		id := e.request(e.a, "req", "a1")
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			_, err := Decide(ctx, tx, viewer(e.a, "a1", false),
				NewDecision{ID: tenanttest.NewID(t).String(), RequestID: id, Decision: requests.DecisionApprove, PlanHash: fmt.Sprintf("%064x", 1), Reason: "looks fine"})
			return err
		})
		for name, sql := range map[string]string{
			"delete":      `DELETE FROM public.workflow_approval_decisions`,
			"comment":     `UPDATE public.workflow_decision_comments SET comment = 'changed'`,
			"flip":        `UPDATE public.workflow_approval_decisions SET decision = 'reject'`,
			"request del": `DELETE FROM public.workflow_requests`,
		} {
			if err := e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error { _, err := tx.Exec(ctx, sql); return err }); err == nil {
				t.Errorf("%s must be refused to the runtime role", name)
			}
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			ds, err := Decisions(ctx, tx, viewer(e.a, "req", false), id)
			if err != nil || len(ds) != 1 || ds[0].Comment != "looks fine" {
				t.Errorf("before erase: %+v %v", ds, err)
			}
			return nil
		})
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			n, err := EraseComments(ctx, tx, e.a.String(), "a1")
			if err != nil || n != 1 {
				t.Errorf("erase: %d %v", n, err)
			}
			ds, err := Decisions(ctx, tx, viewer(e.a, "req", false), id)
			if err != nil || len(ds) != 1 || ds[0].Comment != "" || ds[0].Decision != requests.DecisionApprove {
				t.Errorf("after erase: %+v %v", ds, err)
			}
			return nil
		})
	})
}

// Numbers count from 1 per tenant; sort, search, kind, state, the total and the cursor's sort all hold.
func TestListNarrowsSortsAndCounts(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		e.setSwitch(e.b, true)
		var want []string
		for i := 0; i < 3; i++ {
			want = append(want, e.request(e.a, "req", "appr"))
		}
		e.request(e.b, "req", "appr")
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			v := viewer(e.a, "req", false)
			asc := requests.Sort{Field: requests.SortNumber}
			var got []string
			var cur *Cursor
			for {
				p, err := List(ctx, tx, v, ListOptions{Box: requests.BoxMine, Sort: asc, After: cur, Limit: 2})
				if err != nil {
					return err
				}
				if p.Total != 3 || !slices.Equal(p.Kinds, []string{"test.action"}) {
					t.Errorf("total %d kinds %v", p.Total, p.Kinds)
				}
				for _, r := range p.Items {
					got = append(got, r.ID)
					if r.Number != int64(len(got)) {
						t.Errorf("number %d at position %d", r.Number, len(got))
					}
				}
				if p.Next == nil {
					break
				}
				cur = p.Next
			}
			if !slices.Equal(got, want) {
				t.Errorf("by number: %v want %v", got, want)
			}
			if _, err := List(ctx, tx, v, ListOptions{Box: requests.BoxMine, After: cur}); !errors.Is(err, ErrBadCursor) {
				t.Errorf("a number cursor on the default sort: %v", err)
			}
			for _, f := range []requests.SortField{requests.SortSubmitted, requests.SortKind, requests.SortState} {
				p, err := List(ctx, tx, v, ListOptions{Box: requests.BoxMine, Sort: requests.Sort{Field: f, Desc: true}})
				if err != nil || len(p.Items) != 3 {
					t.Errorf("sort %s: %v %v", f, ids(p), err)
				}
			}
			for q, n := range map[string]int{"r-0002": 1, "TEST.ACT": 3, "%": 0, "_": 0, "' OR true --": 0} {
				p, err := List(ctx, tx, v, ListOptions{Box: requests.BoxMine, Search: q})
				if err != nil || p.Total != n || len(p.Items) != n {
					t.Errorf("search %q: total %d err %v, want %d", q, p.Total, err, n)
				}
			}
			for _, o := range []ListOptions{{Kind: "other"}, {State: requests.StateClosed}, {Priority: "urgent"}} {
				o.Box = requests.BoxMine
				p, err := List(ctx, tx, v, o)
				if err != nil || p.Total != 0 || len(p.Kinds) != 1 {
					t.Errorf("%+v: total %d kinds %v err %v", o, p.Total, p.Kinds, err)
				}
			}
			return nil
		})
	})
}

// A decision on a plan that was re-planned after the approver read it is refused and writes nothing.
func TestDecideRefusesAStalePlanHash(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		id := e.request(e.a, "req", "appr")
		old, next := fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2)
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			return MoveTo(ctx, tx, e.a.String(), Move{ID: id, Version: 2, To: requests.StateInApproval, Stage: 1, PlanHash: next})
		})
		for _, hash := range []string{old, ""} {
			err := e.in(e.a, func(ctx context.Context, tx dbstore.Tx) error {
				_, err := Decide(ctx, tx, viewer(e.a, "appr", false), NewDecision{ID: tenanttest.NewID(t).String(),
					RequestID: id, Decision: requests.DecisionApprove, PlanHash: hash})
				return err
			})
			if !errors.Is(err, ErrPlanChanged) {
				t.Errorf("hash %q: %v", hash, err)
			}
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.workflow_approval_decisions`).Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				t.Errorf("%d decisions recorded", n)
			}
			return nil
		})
	})
}

// Switching off with one executing and one waiting Request succeeds and leaves the executing one.
func TestSwitchOffLeavesRunningRequests(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setSwitch(e.a, true)
		running, waiting := e.request(e.a, "req", "appr"), e.request(e.a, "req", "appr")
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			for i, to := range []requests.State{requests.StateApproved, requests.StateExecuting} {
				if err := MoveTo(ctx, tx, e.a.String(), Move{ID: running, Version: 2 + i, To: to, Stage: 1}); err != nil {
					return err
				}
			}
			return nil
		})
		if res := e.setSwitch(e.a, false); res.Drained != 1 {
			t.Errorf("drained %d, want 1", res.Drained)
		}
		e.must(e.a, func(ctx context.Context, tx dbstore.Tx) error {
			for id, want := range map[string]requests.State{running: requests.StateExecuting, waiting: requests.StateExpired} {
				r, err := Get(ctx, tx, viewer(e.a, "req", false), id)
				if err != nil {
					return err
				}
				if r.State != want {
					t.Errorf("request %s is %s, want %s", id, r.State, want)
				}
			}
			return nil
		})
	})
}

// Decisions racing switch-offs never deadlock: both take the switch row before any Request row.
func TestDecideRacesSwitchOffWithoutDeadlock(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		for i := 0; i < 20; i++ {
			e.setSwitch(e.a, true)
			id := e.request(e.a, "req", "appr")
			var wg sync.WaitGroup
			var decideErr error
			d := NewDecision{ID: tenanttest.NewID(t).String(), RequestID: id, Decision: requests.DecisionApprove,
				PlanHash: fmt.Sprintf("%064x", 1)}
			wg.Go(func() {
				decideErr = e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx dbstore.Tx) error {
					_, err := Decide(ctx, tx, viewer(e.a, "appr", false), d)
					return err
				})
			})
			e.setSwitch(e.a, false) // fails the test on any error, 40P01 included
			wg.Wait()
			if decideErr != nil && !errors.Is(decideErr, ErrDisabled) && !errors.Is(decideErr, ErrNotOpen) {
				t.Fatalf("round %d: %v", i, decideErr)
			}
		}
	})
}
