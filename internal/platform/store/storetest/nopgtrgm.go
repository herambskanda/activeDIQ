package storetest

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/platform/store/migrate"
	"github.com/skenzeriq/activediq/internal/platform/store/preflight"
)

// NoPgTrgm wraps a real owner connection so that the preflight's catalog query sees the pg_trgm extension
// under another name: to the preflight it is a PostgreSQL without the contrib package (T-1128 AC1's
// "stubbed catalog query"), while every other statement reaches the real server.
func NoPgTrgm(c migrate.Conn) migrate.Conn { return noPgTrgm{c} }

type noPgTrgm struct{ migrate.Conn }

func (r noPgTrgm) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if len(args) == 1 && args[0] == preflight.Extension {
		args = []any{"pg_trgm_not_shipped"}
	}
	return r.Conn.QueryRow(ctx, sql, args...)
}
