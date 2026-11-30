// Package migrate is the product's migration runner: the one place that applies migrations/*.sql to a
// customer's database (ADR-0002 rule 4: migrations run under a separate owner role; ADR-0011 rule 4,
// T-1316). The server's `migrate` command (internal/compose/server) opens the owner connection and calls Run.
//
// Run is forward-only and safe to repeat:
//
//  1. It calls the preflight (store/preflight, T-1128) first. When that refuses, Run returns the error
//     before it has created or changed anything, so a refused install leaves the database exactly as it
//     found it. Preflight warnings are logged and do not stop the run.
//  2. It takes a session-level advisory lock, so two servers started together migrate one after the other.
//  3. It records each applied file (name and SHA-256) in schema_migrations, which the runner itself
//     creates. A file already recorded is skipped; a recorded file whose bytes have since changed stops the
//     run (ErrEdited): an applied migration is never edited, a new one is added.
//  4. Each pending file runs, together with its bookkeeping row, in one transaction: a failing file leaves
//     no half-applied schema and is retried whole by the next run.
//  5. A file's "-- after:" lines (migrations.After: what cannot run inside a transaction, VACUUM) run one by
//     one right after its transaction commits. Until all have run, its row says after_done = false, and the
//     next run runs them again before any pending file.
//
// The migration files are repository content embedded in the binary, never input; they are executed as
// multi-statement text with no arguments, exactly as the fitness harness and storetest do.
package migrate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/skenzeriq/activediq/internal/platform/store/preflight"
)

// ErrEdited is returned when a migration that was applied earlier no longer has the bytes that were applied.
var ErrEdited = errors.New("migrate: an applied migration was edited")

// lockKey is the advisory-lock key of the migration runner ("diqmigrt" as ASCII).
const lockKey int64 = 0x6469716d69677274

const (
	lockSQL   = `SELECT pg_advisory_lock($1)`
	unlockSQL = `SELECT pg_advisory_unlock($1)`

	ensureSQL = `CREATE TABLE IF NOT EXISTS schema_migrations (
  name       text        PRIMARY KEY,
  sha256     text        NOT NULL,
  applied_at timestamptz NOT NULL DEFAULT now(),
  after_done boolean     NOT NULL DEFAULT true
)`
	appliedSQL   = `SELECT name, sha256, after_done FROM schema_migrations`
	recordSQL    = `INSERT INTO schema_migrations (name, sha256, after_done) VALUES ($1, $2, $3)`
	afterDoneSQL = `UPDATE schema_migrations SET after_done = true WHERE name = $1`
)

// afterPrefix is the marker migrations.After reads. This package does not import the migrations package
// (only compose/server does); a test holds the two readers to the same statements.
const afterPrefix = "-- after: "

// Conn is the part of *pgx.Conn the runner needs. It must be a connection as the migration owner role.
type Conn interface {
	preflight.Querier
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Result says what a run did.
type Result struct {
	// Applied lists the files this run applied, in order.
	Applied []string
	// Skipped is how many files were already applied.
	Skipped int
	// Report is what the preflight learned.
	Report preflight.Report
}

// Run checks the database with the preflight and applies every pending file of fsys (the *.sql files at
// its root, in name order) as the connection's role. A *preflight.Refusal (errors.As) means nothing was
// applied and nothing was changed.
func Run(ctx context.Context, c Conn, fsys fs.FS, log *slog.Logger) (Result, error) {
	var res Result
	rep, err := preflight.Check(ctx, c)
	res.Report = rep
	if err != nil {
		return res, err
	}
	for _, w := range rep.Warnings {
		log.WarnContext(ctx, "migrate: preflight warning", "warning", w)
	}

	files, err := load(fsys)
	if err != nil {
		return res, err
	}

	if _, err := c.Exec(ctx, lockSQL, lockKey); err != nil {
		return res, fmt.Errorf("migrate: take the migration lock: %w", err)
	}
	defer func() {
		// The lock is the session's; a fresh context lets it be released even when ctx was cancelled.
		_, _ = c.Exec(context.WithoutCancel(ctx), unlockSQL, lockKey)
	}()

	if _, err := c.Exec(ctx, ensureSQL); err != nil {
		return res, fmt.Errorf("migrate: create schema_migrations: %w", err)
	}
	done, err := applied(ctx, c)
	if err != nil {
		return res, err
	}
	// An edited file is refused before any pending file runs.
	for _, f := range files {
		if row, ok := done[f.name]; ok && row.sum != f.sum {
			return res, fmt.Errorf("%w: %s (recorded %.12s…, now %.12s…); add a new migration instead", ErrEdited, f.name, row.sum, f.sum)
		}
	}

	for _, f := range files {
		if row, ok := done[f.name]; ok {
			if !row.afterDone { // an earlier run committed the file and stopped before its after statements ended
				if err := runAfter(ctx, c, f); err != nil {
					return res, err
				}
			}
			res.Skipped++
			continue
		}
		if err := apply(ctx, c, f); err != nil {
			return res, err
		}
		if err := runAfter(ctx, c, f); err != nil {
			return res, err
		}
		res.Applied = append(res.Applied, f.name)
		log.InfoContext(ctx, "migrate: applied", "migration", f.name)
	}
	return res, nil
}

// script is SQL taken verbatim from a migration file. Only load makes one (a test holds that), and its text
// is the only SQL the two static checks let this package run without being a constant (policy.MigrationAppliers).
type script struct{ text string }

type file struct {
	name, sum string
	body      script
	after     []script
}

type appliedRow struct {
	sum       string
	afterDone bool
}

func load(fsys fs.FS) ([]file, error) {
	names, err := fs.Glob(fsys, "*.sql")
	if err != nil {
		return nil, fmt.Errorf("migrate: list migrations: %w", err)
	}
	sort.Strings(names)
	out := make([]file, 0, len(names))
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, fmt.Errorf("migrate: read %s: %w", n, err)
		}
		sum := sha256.Sum256(b)
		f := file{name: n, sum: hex.EncodeToString(sum[:]), body: script{text: string(b)}}
		for _, line := range strings.Split(string(b), "\n") {
			if rest, ok := strings.CutPrefix(line, afterPrefix); ok && strings.TrimSpace(rest) != "" {
				f.after = append(f.after, script{text: strings.TrimSpace(rest)})
			}
		}
		out = append(out, f)
	}
	return out, nil
}

func applied(ctx context.Context, c Conn) (map[string]appliedRow, error) {
	// Query is on pgx.Conn but not on Conn: a transaction is the portable way to read.
	tx, err := c.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("migrate: read schema_migrations: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	rows, err := tx.Query(ctx, appliedSQL)
	if err != nil {
		return nil, fmt.Errorf("migrate: read schema_migrations: %w", err)
	}
	defer rows.Close()
	out := map[string]appliedRow{}
	for rows.Next() {
		var n string
		var row appliedRow
		if err := rows.Scan(&n, &row.sum, &row.afterDone); err != nil {
			return nil, fmt.Errorf("migrate: read schema_migrations: %w", err)
		}
		out[n] = row
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("migrate: read schema_migrations: %w", err)
	}
	return out, nil
}

func apply(ctx context.Context, c Conn, f file) error {
	tx, err := c.Begin(ctx)
	if err != nil {
		return fmt.Errorf("migrate: %s: %w", f.name, err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }() // a no-op after Commit
	// No arguments: pgx sends the whole file through the simple protocol, which allows many statements.
	if _, err := tx.Exec(ctx, f.body.text); err != nil {
		return fmt.Errorf("migrate: %s: %w", f.name, err)
	}
	if _, err := tx.Exec(ctx, recordSQL, f.name, f.sum, len(f.after) == 0); err != nil {
		return fmt.Errorf("migrate: record %s: %w", f.name, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("migrate: commit %s: %w", f.name, err)
	}
	return nil
}

// runAfter runs the file's after statements outside any transaction, then records that they all ran.
func runAfter(ctx context.Context, c Conn, f file) error {
	if len(f.after) == 0 {
		return nil
	}
	for _, s := range f.after {
		if _, err := c.Exec(ctx, s.text); err != nil {
			return fmt.Errorf("migrate: %s: after statement %q: %w", f.name, s.text, err)
		}
	}
	if _, err := c.Exec(ctx, afterDoneSQL, f.name); err != nil {
		return fmt.Errorf("migrate: %s: record the after statements: %w", f.name, err)
	}
	return nil
}
