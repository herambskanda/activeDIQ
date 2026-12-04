package sync_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// T-1298: a refusal is recorded; once an operator acknowledges it the next reconcile may exceed the default
// share, once; the refusal after that needs a new acknowledgement.
func TestReconcileMassDeleteAcknowledgement(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		fo := twoDomains()
		r := e.reconciling(t, newFake(fo.doms...), ncA, ncB)
		r.eng.MassDelete = dsync.MassDeleteStore{}
		if _, err := r.run(context.Background()); err != nil {
			t.Fatal(err)
		}
		var st dsync.MassDeleteStore
		conn := inventory.ConnectionID(e.conn)
		with := func(fn func(ctx context.Context, tx store.Tx) error) error { return e.tx(e.a, fn) }

		// 300 of 1198 (25 %) is over the default limit: refused, and the refusal is recorded.
		r.serve(newFake(variant(fo.doms[0], without(usersOf(fo, ncA, 0, 300)...)), fo.doms[1]))
		if _, err := r.reconcile(dsync.ReconcileOptions{}); !errors.Is(err, inventory.ErrMassDelete) {
			t.Fatalf("first reconcile: %v", err)
		}
		var open dsync.MassDeleteRefusal
		if err := with(func(ctx context.Context, tx store.Tx) (err error) { open, err = st.Open(ctx, tx, conn); return }); err != nil || open.State != "open" || open.Gone != 300 {
			t.Fatalf("recorded refusal %+v, %v", open, err)
		}
		// Refused again: the same row, no flood.
		if _, err := r.reconcile(dsync.ReconcileOptions{}); !errors.Is(err, inventory.ErrMassDelete) {
			t.Fatal(err)
		}
		if err := with(func(ctx context.Context, tx store.Tx) error {
			again, err := st.Open(ctx, tx, conn)
			if err == nil && again.ID != open.ID {
				t.Fatalf("a second row for the same episode")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}

		// An empty or oversized note is refused; a real one grants the allowance.
		if err := with(func(ctx context.Context, tx store.Tx) error {
			_, err := dsync.AcknowledgeTx(st, ctx, tx, conn, open, " ", "alice", time.Now())
			if !errors.Is(err, dsync.ErrInvalidNote) {
				t.Fatalf("empty note: %v", err)
			}
			_, err = dsync.AcknowledgeTx(st, ctx, tx, conn, open, "decommissioned the branch OU", "alice", time.Now())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		rep, err := r.reconcile(dsync.ReconcileOptions{})
		if err != nil || rep.Gone != 300 {
			t.Fatalf("acknowledged reconcile: %+v, %v", rep, err)
		}
		// One-shot: the allowance is spent, so the next mass delete is refused again and needs a new note.
		r.serve(newFake(variant(fo.doms[0], without(usersOf(fo, ncA, 300, 300)...)), fo.doms[1]))
		if _, err := r.reconcile(dsync.ReconcileOptions{}); !errors.Is(err, inventory.ErrMassDelete) {
			t.Fatalf("second refusal: %v", err)
		}
		if err := with(func(ctx context.Context, tx store.Tx) error {
			sh, _, ok, err := st.Allowance(ctx, tx, conn, time.Now())
			if ok || sh != 0 {
				t.Fatalf("allowance survived: %v %v", sh, ok)
			}
			o, err := st.Open(ctx, tx, conn)
			if err != nil || o.State != "open" || o.ID == open.ID {
				t.Fatalf("second refusal row: %+v %v", o, err)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})
}

// T-1298 review: an acknowledgement is bound to the refusal the operator reviewed, and it lapses.
func TestMassDeleteAcknowledgementBoundAndExpiring(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		var st dsync.MassDeleteStore
		conn := inventory.ConnectionID(e.conn)
		with := func(fn func(ctx context.Context, tx store.Tx) error) error { return e.tx(e.a, fn) }
		now := time.Now().UTC()
		refuse := func(gone int, at time.Time) {
			t.Helper()
			if err := with(func(ctx context.Context, tx store.Tx) error {
				return st.Refused(ctx, tx, conn, &inventory.MassDeleteError{Gone: gone, Considered: 100, Share: 0.2, Needed: float64(gone) / 100}, at)
			}); err != nil {
				t.Fatal(err)
			}
		}
		open := func() (r dsync.MassDeleteRefusal) {
			t.Helper()
			if err := with(func(ctx context.Context, tx store.Tx) (err error) { r, err = st.Open(ctx, tx, conn); return }); err != nil {
				t.Fatal(err)
			}
			return
		}
		ack := func(reviewed dsync.MassDeleteRefusal, note string) (err error) {
			_ = with(func(ctx context.Context, tx store.Tx) error {
				_, err = dsync.AcknowledgeTx(st, ctx, tx, conn, reviewed, note, "alice", now)
				return nil
			})
			return
		}
		allowance := func(at time.Time) (ok bool) {
			t.Helper()
			if err := with(func(ctx context.Context, tx store.Tx) (err error) {
				_, _, ok, err = st.Allowance(ctx, tx, conn, at)
				return
			}); err != nil {
				t.Fatal(err)
			}
			return
		}

		// The operator reviewed 30 of 100; the row is refreshed to 90 of 100 before Apply: refused, nothing granted.
		refuse(30, now)
		reviewed := open()
		refuse(90, now)
		if err := ack(reviewed, "reviewed 30"); !errors.Is(err, dsync.ErrRefusalChanged) {
			t.Fatalf("refreshed refusal: %v", err)
		}
		if got := open(); got.State != "open" || allowance(now) {
			t.Fatalf("a changed refusal was acknowledged: %+v", got)
		}
		// Reviewing the current one works; a control-character note is stored verbatim as data.
		reviewed = open()
		note := "line1\nline2,\"=cmd\"\t\x1b[31m"
		if err := ack(reviewed, note); err != nil {
			t.Fatal(err)
		}
		if got := open(); got.Note != note || got.AcknowledgedBy != "alice" {
			t.Fatalf("note not stored verbatim: %q", got.Note)
		}
		// In force before the TTL, lapsed after it.
		if !allowance(now.Add(dsync.AllowanceTTL-time.Minute)) || allowance(now.Add(dsync.AllowanceTTL+time.Minute)) {
			t.Fatal("allowance TTL not honoured")
		}
		// A refusal after the TTL supersedes the lapsed row with a fresh open one that needs a new note.
		later := now.Add(dsync.AllowanceTTL + time.Hour)
		refuse(40, later)
		fresh := open()
		if fresh.State != "open" || fresh.ID == reviewed.ID || fresh.Gone != 40 {
			t.Fatalf("lapsed acknowledgement not superseded: %+v", fresh)
		}
		if allowance(later) {
			t.Fatal("allowance survived supersession")
		}
		// The old refusal's id cannot be acknowledged any more.
		if err := ack(reviewed, "stale"); !errors.Is(err, dsync.ErrRefusalChanged) {
			t.Fatalf("stale refusal: %v", err)
		}
	})
}
