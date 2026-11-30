package store

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/jackc/pgx/v5"
)

// ConnectOwner opens one connection for the migration runner (internal/platform/store/migrate), which
// runs as the owner role and is the only code that applies DDL. It is not a pool and not for request
// handling: the caller closes it when the migration run ends.
//
// It applies the same refusals as Open that do not depend on which role connects: an unparseable DSN
// (never echoed: pgx's own message can carry the password), pgx's simple protocol, a preset app.tenant_id,
// and a database transport that is not verified TLS to a non-loopback host unless allowInsecure is set
// (which is then logged). It does not judge the role: the owner owns objects by design, and the
// preflight (store/preflight) is what the runner calls first.
func ConnectOwner(ctx context.Context, dsn string, allowInsecure bool) (*pgx.Conn, error) {
	cfg, err := guardParse(func() (*pgx.ConnConfig, error) { return pgx.ParseConfig(dsn) })
	if err != nil {
		return nil, err
	}
	if err := checkConnConfig(cfg); err != nil {
		return nil, err
	}
	ts, err := checkTransport(cfg, allowInsecure)
	if err != nil {
		return nil, err
	}
	if ts.OverrideConfigured {
		slog.WarnContext(ctx, "store: the insecure-transport override is set; TLS to the database is not verified for the hosts listed",
			"relaxed_hosts", ts.RelaxedHosts)
	}
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		// pgx's connect error can quote the host list and settings, not the password; keep it for the operator.
		return nil, fmt.Errorf("store: connect as the migration role: %w", err)
	}
	return conn, nil
}
