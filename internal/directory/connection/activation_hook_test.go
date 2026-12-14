package connection_test

import (
	"context"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type hookRec struct {
	got  []connection.ID
	by   []authority.Chain
	fail error
}

func (h *hookRec) ConnectionActivated(_ context.Context, _ store.Tx, _ tenant.ID, c connection.Connection, by authority.Chain) error {
	if h.fail != nil {
		return h.fail
	}
	h.got = append(h.got, c.ID)
	h.by = append(h.by, by)
	return nil
}

// The activation hook runs in the activation's transaction, only when the connection becomes active: a
// refused activation tells nobody, and a hook that fails rolls the activation back.
func TestActivationHookRunsOnlyForARealActivation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ctx := context.Background()
		cl := &fakeClient{}
		h := &hookRec{}
		rec := &recorder{}
		svc, err := connection.NewService(e.reg, cl, rec, connection.WithActivationHook(h))
		if err != nil {
			t.Fatal(err)
		}
		c, err := e.reg.Create(ctx, e.a, forest("corp"))
		if err != nil {
			t.Fatal(err)
		}

		cl.set(overPriv("a"), nil)
		if _, err := svc.Activate(ctx, e.a, c.ID, human("alice")); err == nil {
			t.Fatal("an over-privileged activation was accepted")
		}
		if len(h.got) != 0 {
			t.Fatalf("a refused activation told the hook: %v", h.got)
		}

		// A refusing hook, on an activation that verifies inline: the run is kept, the connection is a
		// draft again (never stranded in verifying) and the denial is audited.
		cl.set(passing(), nil)
		h.fail = &connection.ActivationDeniedError{Privilege: "objects.read"}
		var denied *connection.ActivationDeniedError
		for _, id := range []connection.ID{c.ID, c.ID} { // inline run, then the fresh-result path
			if _, err := svc.Activate(ctx, e.a, id, human("alice")); !errors.As(err, &denied) {
				t.Fatalf("hook refusal = %v", err)
			}
			got, err := e.reg.Get(ctx, e.a, id)
			if err != nil || got.State != connection.StateDraft || got.LastVerificationID == "" {
				t.Fatalf("after a refusing hook: %v %q %v", got.State, got.LastVerificationID, err)
			}
			if last := rec.evs[len(rec.evs)-1]; last.Kind != connection.AuditActivated || last.Outcome != audit.Denied {
				t.Fatalf("last audit event = %s %v, want a denied activation", last.Kind, last.Outcome)
			}
		}

		h.fail = nil
		cl.set(passing(), nil)
		if _, err := svc.Activate(ctx, e.a, c.ID, human("alice")); err != nil {
			t.Fatal(err)
		}
		if len(h.got) != 1 || h.got[0] != c.ID {
			t.Fatalf("hook calls = %v, want one for %s", h.got, c.ID)
		}
	})
}

// Every member of the fan-out receives the activator's chain, in order, and the first failure stops it.
func TestActivationHookFanOutPassesChain(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		ctx := context.Background()
		cl := &fakeClient{}
		cl.set(passing(), nil)
		first, second := &hookRec{}, &hookRec{}
		svc, err := connection.NewService(e.reg, cl, &recorder{}, connection.WithActivationHook(connection.ActivationHooks{first, second}))
		if err != nil {
			t.Fatal(err)
		}
		c, err := e.reg.Create(ctx, e.a, forest("corp"))
		if err != nil {
			t.Fatal(err)
		}
		first.fail = &connection.ActivationDeniedError{Privilege: "directory.read"}
		var denied *connection.ActivationDeniedError
		if _, err := svc.Activate(ctx, e.a, c.ID, human("alice")); !errors.As(err, &denied) || len(second.got) != 0 {
			t.Fatalf("a failing member: %v, later calls %v", err, second.got)
		}
		first.fail = nil
		if _, err := svc.Activate(ctx, e.a, c.ID, human("alice")); err != nil {
			t.Fatal(err)
		}
		for _, h := range []*hookRec{first, second} {
			if len(h.by) != 1 || h.by[0].Requester != human("alice").Requester {
				t.Fatalf("chains = %+v", h.by)
			}
		}
	})
}

type schedRec struct{ n int }

func (r *schedRec) ScheduleCheck(context.Context, store.Tx, tenant.ID) error {
	r.n++
	return nil
}

// An activation outside Service.Activate (the Tier-0 override) goes through LateService, which tells the
// hook and starts the scheduled check; a refusing hook starts nothing.
func TestLateServiceActivationSchedulesTheCheck(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		h, sched := &hookRec{}, &schedRec{}
		svc, err := connection.NewService(e.reg, &fakeClient{}, &recorder{}, connection.WithActivationHook(h), connection.WithScheduler(sched))
		if err != nil {
			t.Fatal(err)
		}
		late := &connection.LateService{}
		late.Bind(svc)
		tell := func() error {
			return e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
				return late.ConnectionActivated(ctx, tx, e.a, connection.Connection{}, human("alice"))
			})
		}
		h.fail = &connection.ActivationDeniedError{Privilege: "objects.read"}
		var denied *connection.ActivationDeniedError
		if err := tell(); !errors.As(err, &denied) || sched.n != 0 {
			t.Fatalf("refused: %v, scheduled %d", err, sched.n)
		}
		h.fail = nil
		if err := tell(); err != nil || len(h.got) != 1 || sched.n != 1 {
			t.Fatalf("activated: %v, told %d, scheduled %d", err, len(h.got), sched.n)
		}
	})
}
