package store

import (
	"context"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// spyRewriter is a custom pgx.QueryRewriter. If pgx ever calls it, it has been handed the raw connection.
type spyRewriter struct{ called *bool }

func (s spyRewriter) RewriteQuery(_ context.Context, _ *pgx.Conn, sql string, args []any) (string, []any, error) {
	*s.called = true
	return sql, args, nil
}

// embedsNamed overrides the promoted RewriteQuery of pgx.NamedArgs.
type embedsNamed struct {
	pgx.NamedArgs
	called *bool
}

func (e embedsNamed) RewriteQuery(_ context.Context, _ *pgx.Conn, sql string, args []any) (string, []any, error) {
	*e.called = true
	return sql, args, nil
}

// isRefusal: the statement was refused for its leading arguments, as a rewriter or as a per-call option.
func isRefusal(err error) bool {
	return errors.Is(err, ErrQueryRewriter) || errors.Is(err, ErrQueryOption)
}

// T-1334: a first argument that is a QueryRewriter other than the two named-argument types is refused
// before any SQL is sent. The Tx has no pgx.Tx behind it, so any call that got past the check would panic.
func TestRefuseRewriterUnit(t *testing.T) {
	var called bool
	x := tx{guard: true}
	refused := map[string][]any{
		"custom":                 {spyRewriter{&called}},
		"pointer to custom":      {&spyRewriter{&called}},
		"embedding NamedArgs":    {embedsNamed{pgx.NamedArgs{"a": 1}, &called}},
		"pointer NamedArgs":      {&pgx.NamedArgs{"a": 1}},
		"pointer Strict":         {&pgx.StrictNamedArgs{"a": 1}},
		"custom with more":       {spyRewriter{&called}, 1, 2},
		"execmode exec, spy":     {pgx.QueryExecModeExec, spyRewriter{&called}},
		"execmode simple, spy":   {pgx.QueryExecModeSimpleProtocol, spyRewriter{&called}},
		"named, spy":             {pgx.NamedArgs{}, spyRewriter{&called}},
		"strict, spy":            {pgx.StrictNamedArgs{}, spyRewriter{&called}},
		"formats, spy":           {pgx.QueryResultFormats{}, spyRewriter{&called}},
		"formats by oid, spy":    {pgx.QueryResultFormatsByOID{}, spyRewriter{&called}},
		"execmode, formats, spy": {pgx.QueryExecModeExec, pgx.QueryResultFormats{}, spyRewriter{&called}},
		"named, named":           {pgx.NamedArgs{}, pgx.NamedArgs{}},
		"named, strict":          {pgx.NamedArgs{}, pgx.StrictNamedArgs{}},
		"execmode, named, spy":   {pgx.QueryExecModeExec, pgx.NamedArgs{}, spyRewriter{&called}},
	}
	for name, args := range refused {
		t.Run(name, func(t *testing.T) {
			if _, err := x.Exec(context.Background(), "SELECT 1", args...); !isRefusal(err) {
				t.Errorf("Exec = %v; want ErrQueryRewriter", err)
			}
			if rows, err := x.Query(context.Background(), "SELECT 1", args...); !isRefusal(err) || rows != nil {
				t.Errorf("Query = %v, %v; want nil, ErrQueryRewriter", rows, err)
			}
			if err := x.QueryRow(context.Background(), "SELECT 1", args...).Scan(); !isRefusal(err) {
				t.Errorf("QueryRow = %v; want ErrQueryRewriter", err)
			}
		})
	}
	if called {
		t.Fatal("a refused rewriter was called")
	}
	for name, args := range map[string][]any{
		"none": nil, "plain": {1, "a"}, "named": {pgx.NamedArgs{"a": 1}}, "strict": {pgx.StrictNamedArgs{"a": 1}},
		"rewriter not first":      {1, spyRewriter{&called}},
		"named then values":       {pgx.NamedArgs{"a": 1}, 1, 2},
		"execmode then named":     {pgx.QueryExecModeExec, pgx.NamedArgs{"a": 1}},
		"spy after a plain value": {1, pgx.NamedArgs{}, spyRewriter{&called}},
	} {
		if err := refuseRewriter(args); err != nil {
			t.Errorf("refuseRewriter(%s) = %v; want nil", name, err)
		}
	}
}

// T-1334 acceptance 1 on PostgreSQL 16 and 18: a body that passes a custom rewriter gets an error, the
// rewriter is never called, the transaction stays usable, and the named-argument types still work.
func TestRewriterRefusedInTransaction(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s, Config{})
		var called bool
		err := e.db.WithTenant(context.Background(), e.a, func(ctx context.Context, tx Tx) error {
			if _, err := tx.Exec(ctx, `SELECT 7`, spyRewriter{&called}); !isRefusal(err) {
				t.Errorf("Exec = %v; want ErrQueryRewriter", err)
			}
			if _, err := tx.Query(ctx, `SELECT 7`, spyRewriter{&called}); !isRefusal(err) {
				t.Errorf("Query = %v; want ErrQueryRewriter", err)
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT 7`, spyRewriter{&called}).Scan(&n); !isRefusal(err) {
				t.Errorf("QueryRow = %v; want ErrQueryRewriter", err)
			}
			for _, args := range [][]any{
				{pgx.QueryExecModeExec, spyRewriter{&called}},
				{pgx.QueryExecModeSimpleProtocol, spyRewriter{&called}},
				{pgx.NamedArgs{}, spyRewriter{&called}},
				{pgx.QueryResultFormats{}, spyRewriter{&called}},
				{pgx.QueryExecModeExec, pgx.QueryResultFormats{}, spyRewriter{&called}},
			} {
				if _, err := tx.Query(ctx, `SELECT 7`, args...); !isRefusal(err) {
					t.Errorf("Query with %v = %v; want ErrQueryRewriter", args, err)
				}
				if _, err := tx.Exec(ctx, `SELECT 7`, args...); !isRefusal(err) {
					t.Errorf("Exec with %v = %v; want ErrQueryRewriter", args, err)
				}
			}
			for _, args := range []any{pgx.NamedArgs{"v": 7}, pgx.StrictNamedArgs{"v": 7}} {
				n = 0
				if err := tx.QueryRow(ctx, `SELECT @v::int`, args).Scan(&n); err != nil || n != 7 {
					t.Errorf("QueryRow with %T = %d, %v; want 7", args, n, err)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if called {
			t.Fatal("a refused rewriter was called: it got the raw connection")
		}
	})
}
