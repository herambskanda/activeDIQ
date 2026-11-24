package reports_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/attr/secretattr"
	"github.com/skenzeriq/activediq/internal/modules/reports"
	"github.com/skenzeriq/activediq/internal/modules/reports/run"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// retRoles: "olga" holds reports.retention.set; every other name takes the shipped role's permissions.
type retRoles map[authority.PrincipalID]string

func (retRoles) FactsQuery(_ authority.Chain, _ authz.Permission, t authority.TargetRef) authority.FactsQuery {
	return authority.FactsQuery{Target: t}
}

func (h retRoles) Authorize(_ context.Context, c authority.Chain, p authz.Permission, t authority.TargetRef, _ authority.Facts) error {
	name := h[c.Requester.ID]
	perms := []authz.Permission{reports.PermSetRetention}
	if name != "owner" {
		perms = nil
		for _, r := range rbac.BuiltInRoles() {
			if r.Name == name {
				perms = r.Permissions
			}
		}
	}
	if slices.Contains(perms, p) && t.Class == reports.TargetClassSettings {
		return nil
	}
	return errors.New("not granted")
}

type retFacts struct{}

func (retFacts) Facts(context.Context, authority.Pins, authority.FactsQuery) (authority.Facts, error) {
	return authority.Facts{Exists: true}, nil
}

type retRecorder struct {
	mu  sync.Mutex
	evs []audit.Event
}

func (r *retRecorder) Append(_ context.Context, _ store.Tx, ev audit.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
	return nil
}

func (r *retRecorder) last() audit.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.evs) == 0 {
		return audit.Event{}
	}
	return r.evs[len(r.evs)-1]
}

type retEnv struct {
	db     *store.DB
	tid    tenant.ID
	runner *operation.Runner
	rec    *retRecorder
	act    operation.Action
	seq    int
}

func retSetup(t *testing.T, s *storetest.Server) *retEnv {
	t.Helper()
	d := s.NewDatabase(t)
	d.Migrate(t)
	tid := tenanttest.Seed(t, d.ExecOwner, "A")
	db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	a, err := reports.SetRetention()
	if err != nil {
		t.Fatal(err)
	}
	reg, err := operation.NewRegistry(a)
	if err != nil {
		t.Fatal(err)
	}
	rec := &retRecorder{}
	runner, err := operation.NewRunner(operation.Config{SecretAttr: secretattr.IsStatic, DB: db, Audit: rec, Facts: retFacts{}, Registry: reg, Now: time.Now,
		Authz: retRoles{"olga": "owner", "helen": "helpdesk-operator"}})
	if err != nil {
		t.Fatal(err)
	}
	return &retEnv{db: db, tid: tid, runner: runner, rec: rec, act: a}
}

func (e *retEnv) req(actor string, in reports.RetentionInput) operation.Request {
	e.seq++
	raw, _ := json.Marshal(in)
	return operation.Request{Tenant: e.tid, Actor: authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(actor), Kind: authority.Human}},
		Action: reports.SetRetentionActionID, Input: raw, Operation: step.OperationID("op-ret-" + string(rune('a'+e.seq)))}
}

func (e *retEnv) get(t *testing.T) run.Settings {
	t.Helper()
	var got run.Settings
	if err := e.db.WithTenant(context.Background(), e.tid, func(ctx context.Context, tx store.Tx) (err error) {
		got, err = run.SettingsStore{}.Get(ctx, tx)
		return
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

// AC2: a value outside 1 to 30 is refused at preview (Plan), writes nothing and appends no success event.
func TestRetentionRefusedOutsideRange(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := retSetup(t, s)
		ctx := context.Background()
		for _, days := range []int{-1, 0, 31, 365} {
			raw, _ := json.Marshal(reports.RetentionInput{Days: days})
			err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
				_, err := e.act.Plan(ctx, operation.PlanContext{Tx: tx}, raw)
				return err
			})
			if !errors.Is(err, operation.ErrInvalid) {
				t.Errorf("preview of %d days: %v", days, err)
			}
			if _, err := e.runner.RunStore(ctx, e.req("olga", reports.RetentionInput{Days: days})); !errors.Is(err, operation.ErrInvalid) {
				t.Errorf("run of %d days: %v", days, err)
			}
		}
		if got := e.get(t); got.Version != 0 || got.RetentionDays != run.DefaultRetentionDays {
			t.Fatalf("a refused value wrote: %+v", got)
		}
		// the bounds themselves are accepted
		for _, days := range []int{1, 30} {
			if _, err := e.runner.RunStore(ctx, e.req("olga", reports.RetentionInput{Days: days})); err != nil {
				t.Errorf("%d days: %v", days, err)
			}
		}
	})
}

// A requester without the permission changes nothing.
func TestRetentionNeedsPermission(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := retSetup(t, s)
		for _, who := range []string{"helen", "mallory"} {
			if _, err := e.runner.RunStore(context.Background(), e.req(who, reports.RetentionInput{Days: 14})); !errors.Is(err, operation.ErrDenied) {
				t.Errorf("%s: %v", who, err)
			}
		}
		if got := e.get(t); got.Version != 0 {
			t.Fatalf("denied request wrote: %+v", got)
		}
	})
}

// AC3: applying a change is audited with before and after, and undo (the Action's inverse, run through the
// kernel) restores the previous value.
func TestRetentionAuditedAndUndoRestores(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := retSetup(t, s)
		ctx := context.Background()
		if _, err := e.runner.RunStore(ctx, e.req("olga", reports.RetentionInput{Days: 14})); err != nil {
			t.Fatal(err)
		}
		ev := e.rec.last()
		if ev.Kind != reports.AuditRetentionSet || ev.Outcome != audit.Success || ev.Actor.Requester.ID != "olga" || ev.Target.Class != reports.TargetClassSettings {
			t.Fatalf("event %+v", ev)
		}
		if len(ev.Changes) != 1 || ev.Changes[0].Attribute != "retention_days" ||
			!slices.Equal(ev.Changes[0].Before, []string{"7"}) || !slices.Equal(ev.Changes[0].After, []string{"14"}) {
			t.Fatalf("changes %+v", ev.Changes)
		}
		if got := e.get(t); got.RetentionDays != 14 || got.Version != 1 {
			t.Fatalf("after apply %+v", got)
		}

		// Plan the next change, then take the inverse of that step: it is the value just before it.
		raw, _ := json.Marshal(reports.RetentionInput{Days: 3})
		var plan []operation.StepPlan
		if err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) (err error) {
			plan, err = e.act.Plan(ctx, operation.PlanContext{Tx: tx}, raw)
			return
		}); err != nil || len(plan) != 1 || plan[0].Reversibility != operation.Reversible {
			t.Fatalf("plan %v %v", plan, err)
		}
		if _, err := e.runner.RunStore(ctx, e.req("olga", reports.RetentionInput{Days: 3})); err != nil {
			t.Fatal(err)
		}
		if got := e.get(t); got.RetentionDays != 3 || got.Version != 2 {
			t.Fatalf("after second apply %+v", got)
		}
		inv, err := e.act.Inverse(plan[0], operation.Outcome{Payload: []byte(`{"version":2}`)})
		if err != nil {
			t.Fatal(err)
		}
		var back reports.RetentionInput
		if err := json.Unmarshal(inv, &back); err != nil || back.Days != 14 {
			t.Fatalf("inverse %s %v", inv, err)
		}
		if _, err := e.runner.RunStore(ctx, operation.Request{Tenant: e.tid, Actor: e.req("olga", back).Actor, Action: reports.SetRetentionActionID,
			Input: inv, Operation: "op-ret-undo"}); err != nil {
			t.Fatal(err)
		}
		if got := e.get(t); got.RetentionDays != 14 || got.Version != 3 {
			t.Fatalf("after undo %+v", got)
		}
	})
}
