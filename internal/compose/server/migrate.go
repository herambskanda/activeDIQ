package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/migrate"
	"github.com/skenzeriq/activediq/internal/platform/store/preflight"
	"github.com/skenzeriq/activediq/migrations"
)

// EnvMigrateDSN is the pgx connection string of the migration (owner) role, used only by
// `activediq-server migrate`. It is never the runtime DSN: the server refuses to run as the owner, and the
// migration step must not run as the runtime role. The value carries credentials and is never logged.
const EnvMigrateDSN = "ACTIVEDIQ_MIGRATE_DSN"

// ErrMigrationRefused is returned by Migrate when the preflight refused the database. Nothing was applied
// and the database is unchanged; stderr already told the administrator what to change.
var ErrMigrationRefused = errors.New("migrate: the database cannot be migrated (nothing was changed; see above)")

// ErrNoMigrateDSN is returned when EnvMigrateDSN is empty.
var ErrNoMigrateDSN = errors.New("migrate: no migration database configured (" + EnvMigrateDSN + ")")

// Migrate is `activediq-server migrate` (ADR-0011 rule 4, T-1316): it connects as the migration role,
// runs the install preflight, and only when that passes applies the embedded migrations. When the
// preflight refuses it applies none, writes each refusal's detail and fix to stderr, and returns
// ErrMigrationRefused (the command exits non-zero). Preflight warnings go to the log; the applied list goes
// to stdout. It takes no arguments.
func Migrate(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) error {
	return migrateWith(ctx, args, getenv, stdout, stderr, nil)
}

// migrateWith is Migrate with a seam for tests: wrap, when set, decorates the connection the runner uses.
func migrateWith(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer,
	wrap func(migrate.Conn) migrate.Conn) error {
	if len(args) != 0 {
		return fmt.Errorf("migrate: takes no arguments (the database comes from %s)", EnvMigrateDSN)
	}
	dsn := getenv(EnvMigrateDSN)
	if dsn == "" {
		return ErrNoMigrateDSN
	}
	conn, err := store.ConnectOwner(ctx, dsn, false)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.WithoutCancel(ctx)) }()

	var c migrate.Conn = conn
	if wrap != nil {
		c = wrap(c)
	}
	res, err := migrate.Run(ctx, c, migrations.FS, slog.Default())
	if err != nil {
		if refusals := refusalsOf(err); len(refusals) > 0 {
			for _, r := range refusals {
				fmt.Fprintf(stderr, "activediq-server: cannot migrate: %s\n  What to do: %s\n", r.Detail, r.Fix)
			}
			return ErrMigrationRefused
		}
		return err
	}
	for _, n := range res.Applied {
		fmt.Fprintf(stdout, "applied %s\n", n)
	}
	fmt.Fprintf(stdout, "migrations up to date: %d applied, %d already applied\n", len(res.Applied), res.Skipped)
	return nil
}

// refusalsOf collects every *preflight.Refusal in err, which may be a join of several.
func refusalsOf(err error) []*preflight.Refusal {
	var out []*preflight.Refusal
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		if r, ok := e.(*preflight.Refusal); ok {
			out = append(out, r)
			return
		}
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			for _, x := range u.Unwrap() {
				walk(x)
			}
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		}
	}
	walk(err)
	return out
}
