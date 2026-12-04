package store

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// connExposer is any value a body could convert a result to in order to reach the connection.
type connExposer interface{ Conn() *pgx.Conn }

// T-2557: rows from tx.Query answer Conn() with nil, so the body cannot reach the raw connection; the
// QueryRow result converts to nothing that exposes it; pgx's helpers behave as before.
func checkNoConn(t *testing.T, ctx context.Context, tx Tx) {
	t.Helper()
	rows, err := tx.Query(ctx, `SELECT 7`)
	if err != nil {
		t.Fatal(err)
	}
	if c := rows.Conn(); c != nil {
		t.Error("rows.Conn() != nil: the raw connection is reachable")
	}
	rows.Close()
	if _, ok := any(rows).(interface{ Unwrap() pgx.Rows }); ok {
		t.Error("rows expose the wrapped pgx.Rows")
	}

	row := tx.QueryRow(ctx, `SELECT 7`)
	if _, ok := row.(connExposer); ok {
		t.Error("QueryRow result converts to a type with Conn()")
	}
	if _, ok := row.(pgx.Rows); ok {
		t.Error("QueryRow result converts to pgx.Rows")
	}
	var n int
	if err := row.Scan(&n); err != nil || n != 7 {
		t.Errorf("QueryRow scan = %d, %v", n, err)
	}

	rows, err = tx.Query(ctx, `SELECT g FROM generate_series(1, 3) g`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[int32])
	if err != nil || len(got) != 3 || got[2] != 3 {
		t.Errorf("CollectRows = %v, %v", got, err)
	}
	rows, err = tx.Query(ctx, `SELECT g FROM generate_series(1, 3) g`)
	if err != nil {
		t.Fatal(err)
	}
	var sum int32
	var v int32
	if _, err := pgx.ForEachRow(rows, []any{&v}, func() error { sum += v; return nil }); err != nil || sum != 6 {
		t.Errorf("ForEachRow sum = %d, %v", sum, err)
	}
}

func TestOwnedRowsUnit(t *testing.T) {
	var r any = ownedRows{}
	if _, ok := r.(connExposer); !ok {
		t.Fatal("ownedRows must satisfy pgx.Rows")
	}
	if (ownedRows{}).Conn() != nil {
		t.Fatal("Conn() != nil")
	}
	if _, ok := any(ownedRow{}).(connExposer); ok {
		t.Fatal("ownedRow exposes Conn")
	}
}

func TestQueryResultsHideConnection(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s, Config{})
		ctx := context.Background()
		if err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx Tx) error {
			checkNoConn(t, ctx, tx)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		hooked := false
		slot := NewSlot[int]()
		e.db.SetBeforeCommit(func(ctx context.Context, tx Tx, _ tenant.ID) error {
			hooked = true
			slot.Take(tx)
			checkNoConn(t, ctx, tx)
			return nil
		})
		if err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx Tx) error {
			return slot.Update(tx, func(*int) error { return nil })
		}); err != nil {
			t.Fatal(err)
		}
		if !hooked {
			t.Fatal("hook did not run")
		}
	})
}
