package finding

import (
	"context"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

type recSink struct {
	mu  sync.Mutex
	evs []audit.Event
}

func (r *recSink) Append(_ context.Context, _ store.Tx, ev audit.Event) error {
	if err := ev.Validate(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evs = append(r.evs, ev)
	return nil
}

var sys = authority.Chain{Requester: authority.Principal{ID: "system:totp-notice", Kind: authority.System}}

type env struct {
	db   *store.DB
	a, b tenant.ID
	sink *recSink
	st   *Store
	now  time.Time
}

func each(t *testing.T, fn func(t *testing.T, e *env)) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewDatabase(t)
		d.Migrate(t)
		a := tenanttest.Seed(t, d.ExecOwner, "A")
		b := tenanttest.Seed(t, d.ExecOwner, "B")
		db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		e := &env{db: db, a: a, b: b, sink: &recSink{}, now: time.Now().UTC().Truncate(time.Millisecond)}
		e.st = New(e.sink, func() time.Time { e.now = e.now.Add(time.Second); return e.now })
		fn(t, e)
	})
}

func (e *env) in(t *testing.T, id tenant.ID, f func(ctx context.Context, tx store.Tx)) {
	t.Helper()
	if err := e.db.WithTenant(context.Background(), id, func(ctx context.Context, tx store.Tx) error { f(ctx, tx); return nil }); err != nil {
		t.Fatal(err)
	}
}

var totp = Raise{Key: "authn.totp_notice_abandoned", Severity: Warning, Message: "A TOTP enrolment notice could not be delivered."}

// AC1: raising stores one open finding; raising again is idempotent.
func TestRaiseIsIdempotent(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		var first Finding
		e.in(t, e.a, func(ctx context.Context, tx store.Tx) {
			f, created, err := e.st.Raise(ctx, tx, sys, totp)
			if err != nil || !created || f.ID == "" || f.ClearedAt != nil || f.Key != totp.Key {
				t.Fatalf("raise: %+v %v %v", f, created, err)
			}
			first = f
		})
		e.in(t, e.a, func(ctx context.Context, tx store.Tx) {
			f, created, err := e.st.Raise(ctx, tx, sys, totp)
			if err != nil || created || f.ID != first.ID {
				t.Fatalf("second raise: %+v %v %v", f, created, err)
			}
			l, err := e.st.ListOpen(ctx, tx)
			if err != nil || len(l) != 1 {
				t.Fatalf("list: %+v %v", l, err)
			}
		})
		if n := len(e.sink.evs); n != 1 {
			t.Fatalf("audit events %d, want 1 (idempotent raise writes none)", n)
		}
	})
}

// AC2 + AC4: clear stamps cleared_at, drops it from the open list, audits; a re-raise opens a new finding.
func TestClearAndReraise(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		var first Finding
		e.in(t, e.a, func(ctx context.Context, tx store.Tx) {
			first, _, _ = e.st.Raise(ctx, tx, sys, totp)
			if ok, err := e.st.Clear(ctx, tx, sys, totp.Key); err != nil || !ok {
				t.Fatalf("clear: %v %v", ok, err)
			}
			if l, _ := e.st.ListOpen(ctx, tx); len(l) != 0 {
				t.Fatalf("still listed: %+v", l)
			}
			if ok, err := e.st.Clear(ctx, tx, sys, totp.Key); err != nil || ok {
				t.Fatalf("second clear: %v %v", ok, err)
			}
			var cleared *time.Time
			if err := tx.QueryRow(ctx, `SELECT cleared_at FROM public.health_findings WHERE id = $1`, first.ID).Scan(&cleared); err != nil || cleared == nil {
				t.Fatalf("cleared_at: %v %v", cleared, err)
			}
			f, created, err := e.st.Raise(ctx, tx, sys, totp)
			if err != nil || !created || f.ID == first.ID {
				t.Fatalf("re-raise: %+v %v %v", f, created, err)
			}
		})
		kinds := []audit.Kind{}
		for _, ev := range e.sink.evs {
			kinds = append(kinds, ev.Kind)
			if ev.Actor.Requester.ID != sys.Requester.ID || ev.Target.Class != "health_finding" || ev.Outcome != audit.Success {
				t.Errorf("event %+v", ev)
			}
		}
		want := []audit.Kind{KindRaised, KindCleared, KindRaised}
		if len(kinds) != 3 || kinds[0] != want[0] || kinds[1] != want[1] || kinds[2] != want[2] {
			t.Fatalf("kinds %v, want %v", kinds, want)
		}
		if e.sink.evs[0].ID == e.sink.evs[1].ID {
			t.Fatal("event IDs collide")
		}
	})
}

// AC3: tenant isolation.
func TestTenantIsolation(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		e.in(t, e.a, func(ctx context.Context, tx store.Tx) {
			if _, _, err := e.st.Raise(ctx, tx, sys, totp); err != nil {
				t.Fatal(err)
			}
		})
		e.in(t, e.b, func(ctx context.Context, tx store.Tx) {
			if l, err := e.st.ListOpen(ctx, tx); err != nil || len(l) != 0 {
				t.Fatalf("B sees A's findings: %+v %v", l, err)
			}
			if ok, err := e.st.Clear(ctx, tx, sys, totp.Key); err != nil || ok {
				t.Fatalf("B cleared A's finding: %v %v", ok, err)
			}
			// The same key is independent per tenant.
			if _, created, err := e.st.Raise(ctx, tx, sys, Raise{Key: totp.Key, Severity: Info, Message: "B"}); err != nil || !created {
				t.Fatalf("B raise: %v %v", created, err)
			}
		})
		e.in(t, e.a, func(ctx context.Context, tx store.Tx) {
			l, err := e.st.ListOpen(ctx, tx)
			if err != nil || len(l) != 1 || l[0].Message != totp.Message {
				t.Fatalf("A list: %+v %v", l, err)
			}
		})
	})
}

func TestNoTenantAndInvalid(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		if err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', '', true)`); err != nil {
				return err
			}
			if _, _, err := e.st.Raise(ctx, tx, sys, totp); err != ErrNoTenant {
				t.Errorf("raise: %v", err)
			}
			if _, err := e.st.ListOpen(ctx, tx); err != ErrNoTenant {
				t.Errorf("list: %v", err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	})
	for _, r := range []Raise{{Key: "Bad Key", Severity: Info, Message: "x"}, {Key: "k", Severity: "loud", Message: "x"}, {Key: "k", Severity: Info}} {
		if err := r.validate(); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
}

// Audit failure rolls the change back with it (the event commits with the change).
func TestAuditFailureFailsRaise(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		bad := New(failSink{}, nil)
		err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx store.Tx) error {
			_, _, err := bad.Raise(ctx, tx, sys, totp)
			return err
		})
		if err == nil {
			t.Fatal("raise succeeded with a failing audit sink")
		}
		e.in(t, e.a, func(ctx context.Context, tx store.Tx) {
			if l, _ := e.st.ListOpen(ctx, tx); len(l) != 0 {
				t.Fatalf("finding survived the failed audit: %+v", l)
			}
		})
	})
}

type failSink struct{}

func (failSink) Append(context.Context, store.Tx, audit.Event) error { return context.DeadlineExceeded }
