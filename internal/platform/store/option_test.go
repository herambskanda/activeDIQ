package store

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-1358: pgx treats a leading QueryExecMode, QueryResultFormats or QueryResultFormatsByOID as a per-call
// option. QueryExecModeSimpleProtocol would interpolate the parameters client-side for that call (SQL-20).
// The Tx has no pgx.Tx behind it, so any call that got past the check would panic.
func TestRefuseQueryOptionUnit(t *testing.T) {
	x := tx{guard: true}
	refused := map[string][]any{
		"simple protocol":          {pgx.QueryExecModeSimpleProtocol},
		"simple protocol, value":   {pgx.QueryExecModeSimpleProtocol, "a'b"},
		"unknown mode":             {pgx.QueryExecMode(99)},
		"zero mode":                {pgx.QueryExecMode(0)},
		"formats":                  {pgx.QueryResultFormats{pgx.BinaryFormatCode}},
		"formats by oid":           {pgx.QueryResultFormatsByOID{}},
		"exec, then simple":        {pgx.QueryExecModeExec, pgx.QueryExecModeSimpleProtocol},
		"named, then simple":       {pgx.NamedArgs{"a": 1}, pgx.QueryExecModeSimpleProtocol},
		"exec, formats, value":     {pgx.QueryExecModeExec, pgx.QueryResultFormats{}, 1},
		"formats by oid, value":    {pgx.QueryResultFormatsByOID{}, 1},
		"named, formats":           {pgx.NamedArgs{"a": 1}, pgx.QueryResultFormats{}},
		"simple protocol, strict":  {pgx.QueryExecModeSimpleProtocol, pgx.StrictNamedArgs{"a": 1}},
		"cache statement, formats": {pgx.QueryExecModeCacheStatement, pgx.QueryResultFormats{}},
	}
	for name, args := range refused {
		t.Run(name, func(t *testing.T) {
			if _, err := x.Exec(context.Background(), "SELECT 1", args...); !errors.Is(err, ErrQueryOption) {
				t.Errorf("Exec = %v; want ErrQueryOption", err)
			}
			if rows, err := x.Query(context.Background(), "SELECT 1", args...); !errors.Is(err, ErrQueryOption) || rows != nil {
				t.Errorf("Query = %v, %v; want nil, ErrQueryOption", rows, err)
			}
			if err := x.QueryRow(context.Background(), "SELECT 1", args...).Scan(); !errors.Is(err, ErrQueryOption) {
				t.Errorf("QueryRow = %v; want ErrQueryOption", err)
			}
		})
	}
	for name, args := range map[string][]any{
		"cache statement": {pgx.QueryExecModeCacheStatement}, "cache describe": {pgx.QueryExecModeCacheDescribe},
		"describe exec": {pgx.QueryExecModeDescribeExec}, "exec": {pgx.QueryExecModeExec, 1},
		"exec, named":                      {pgx.QueryExecModeExec, pgx.NamedArgs{"a": 1}},
		"simple protocol is not an option": {1, pgx.QueryExecModeSimpleProtocol},
	} {
		if err := refuseRewriter(args); err != nil {
			t.Errorf("refuseRewriter(%s) = %v; want nil", name, err)
		}
	}
}

// T-1358 acceptance 1 on PostgreSQL 16 and 18: the refusal happens in a real transaction, which stays
// usable, and the server-side modes reportsql relies on still work.
func TestQueryOptionRefusedInTransaction(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s, Config{})
		err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx Tx) error {
			for _, args := range [][]any{
				{pgx.QueryExecModeSimpleProtocol, 7},
				{pgx.QueryResultFormats{pgx.BinaryFormatCode}, 7},
				{pgx.QueryResultFormatsByOID{}, 7},
				{pgx.QueryExecModeExec, pgx.QueryResultFormats{}, 7},
			} {
				if _, err := tx.Exec(ctx, `SELECT $1::int`, args...); !errors.Is(err, ErrQueryOption) {
					t.Errorf("Exec with %v = %v; want ErrQueryOption", args, err)
				}
				if _, err := tx.Query(ctx, `SELECT $1::int`, args...); !errors.Is(err, ErrQueryOption) {
					t.Errorf("Query with %v = %v; want ErrQueryOption", args, err)
				}
				var n int
				if err := tx.QueryRow(ctx, `SELECT $1::int`, args...).Scan(&n); !errors.Is(err, ErrQueryOption) {
					t.Errorf("QueryRow with %v = %v; want ErrQueryOption", args, err)
				}
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT $1::int`, pgx.QueryExecModeExec, 7).Scan(&n); err != nil || n != 7 {
				t.Errorf("QueryExecModeExec = %d, %v; want 7", n, err)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}
