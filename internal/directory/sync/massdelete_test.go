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
			_, err := st.Acknowledge(ctx, tx, conn, " ", "alice", time.Now())
			if !errors.Is(err, dsync.ErrInvalidNote) {
				t.Fatalf("empty note: %v", err)
			}
			_, err = st.Acknowledge(ctx, tx, conn, "decommissioned the branch OU", "alice", time.Now())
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
			sh, _, ok, err := st.Allowance(ctx, tx, conn)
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
