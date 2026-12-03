package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// T-2558. Cross-tenant channels a transaction body can reach without touching a row: LISTEN/NOTIFY and pg_notify,
// pg_logical_emit_message (the WAL) and session-level advisory locks. None carries a tenant_id and row-level
// security does not apply to them.

// What a tenant body can do when nothing blocks the channel, and whom it reaches (acceptance 1). If one of these
// premises stops holding on a PostgreSQL version, the matching decision below should be reconsidered.
func TestSharedChannelPremises(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()

		t.Run("NOTIFY needs no privilege: a body's notification reaches another tenant's listening session", func(t *testing.T) {
			e := setup(t, s, Config{MaxConns: 1})
			listener, err := pgx.Connect(ctx, e.d.AppDSN()) // stands for a session used by tenant B
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close(ctx)
			if _, err := listener.Exec(ctx, `LISTEN adq_premise`); err != nil {
				t.Fatalf("LISTEN as the runtime role: %v", err)
			}
			// Straight to the server, not through the store (which refuses it, see below): this is what the
			// database allows the runtime role.
			raw, err := pgx.Connect(ctx, e.d.AppDSN())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close(ctx)
			if _, err := raw.Exec(ctx, `NOTIFY adq_premise, 'from tenant A'`); err != nil {
				t.Fatalf("NOTIFY as the runtime role = %v; the premise is that it needs no privilege", err)
			}
			wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			n, err := listener.WaitForNotification(wctx)
			if err != nil || n.Payload != "from tenant A" {
				t.Fatalf("listener got %+v, %v; want the notification", n, err)
			}
		})

		t.Run("pg_notify (when executable) reaches every listener", func(t *testing.T) {
			e := setup(t, s, Config{MaxConns: 1})
			e.d.Break(t, storetest.GrantChannelFunction(`pg_notify`))
			listener, err := pgx.Connect(ctx, e.d.AppDSN())
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close(ctx)
			if _, err := listener.Exec(ctx, `LISTEN adq_premise2`); err != nil {
				t.Fatal(err)
			}
			if err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx Tx) error {
				_, err := tx.Exec(ctx, `SELECT pg_notify('adq_premise2', 'x')`)
				return err
			}); err != nil {
				t.Fatalf("pg_notify with the grant in place = %v; want success (the premise)", err)
			}
			wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			if _, err := listener.WaitForNotification(wctx); err != nil {
				t.Fatalf("listener got no notification: %v", err)
			}
		})

		t.Run("pg_logical_emit_message (when executable) writes into the WAL every tenant shares", func(t *testing.T) {
			e := setup(t, s, Config{MaxConns: 1})
			e.d.Break(t, storetest.GrantChannelFunction(`pg_logical_emit_message`))
			var lsn string
			if err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx Tx) error {
				return tx.QueryRow(ctx, `SELECT pg_logical_emit_message(true, 'tenant-a', repeat('x', 1000))::text`).Scan(&lsn)
			}); err != nil || lsn == "" || lsn == "0/0" {
				t.Fatalf("pg_logical_emit_message with the grant in place = %q, %v; want an LSN (the premise)", lsn, err)
			}
		})

		t.Run("a session advisory lock held by a body blocks other tenants and the migration runner's key", func(t *testing.T) {
			e := setup(t, s, Config{MaxConns: 1})
			e.d.Break(t, storetest.GrantChannelFunction(`pg_advisory_lock`))
			const migrateKey = int64(0x6469716d69677274) // migrate.lockKey
			other, err := pgx.Connect(ctx, e.d.AppDSN())
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close(ctx)
			var free bool
			err = e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx Tx) error {
				if _, err := tx.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrateKey); err != nil {
					return err
				}
				// Another tenant's session, while A's body is still running: the transaction-level try lock on the
				// same key (the namespace is shared by every tenant) is refused.
				return other.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock($1)`, migrateKey).Scan(&free)
			})
			if err != nil || free {
				t.Fatalf("second session got the lock = %v, %v; the premise is that a body's session lock blocks it", free, err)
			}
		})
	})
}

// Acceptance 3: every direct and indirect form is refused, and nothing is delivered.
func TestTenantTransactionCannotUseSharedChannels(t *testing.T) {
	functionForms := []string{
		`SELECT pg_notify('c', 'p')`,
		`SELECT pg_catalog.pg_notify('c', 'p')`,
		`SELECT "pg_notify"('c', 'p')`,
		`SELECT PG_NOTIFY('c', 'p')`,
		`WITH x AS MATERIALIZED (SELECT pg_notify('c', 'p') AS n) SELECT n FROM x`,
		`SELECT 1 WHERE pg_notify('c', 'p') IS NOT NULL`,
		`SELECT count(*) FROM generate_series(1, 2) g WHERE pg_notify('c', g::text) IS NULL`,
		`EXPLAIN ANALYZE SELECT pg_notify('c', 'p')`,
		`SELECT pg_logical_emit_message(true, 'p', 'm')`,
		`SELECT pg_logical_emit_message(false, 'p', '\x00'::bytea)`,
		`SELECT pg_catalog.pg_logical_emit_message(true, 'p', 'm')`,
		`SELECT pg_advisory_lock(1)`,
		`SELECT pg_advisory_lock(1, 2)`,
		`SELECT pg_advisory_lock_shared(1)`,
		`SELECT pg_advisory_lock_shared(1, 2)`,
		`SELECT pg_try_advisory_lock(1)`,
		`SELECT pg_try_advisory_lock(1, 2)`,
		`SELECT pg_try_advisory_lock_shared(1)`,
		`SELECT pg_try_advisory_lock_shared(1, 2)`,
		`SELECT pg_catalog.pg_advisory_lock(1)`,
		`WITH x AS MATERIALIZED (SELECT pg_advisory_lock(1)) SELECT 1 FROM x`,
	}
	statementForms := []string{
		`NOTIFY c`,
		`notify c, 'p'`,
		`NOTIFY "c", 'p'`,
		"/* c */ NOTIFY\n c",
		`SELECT 1; NOTIFY c`,
		`SELECT $$ -- $$; NOTIFY c`,
		`LISTEN c`,
		`listen "c"`,
		`SELECT 1; LISTEN c`,
		`LISTEN *`,
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s, Config{MaxConns: 1})
		ctx := context.Background()
		for _, sql := range functionForms {
			for how, run := range bodyRunners(sql) {
				err := e.db.WithTenant(ctx, e.a, run)
				var pe *pgconn.PgError
				if !errors.As(err, &pe) || pe.Code != "42501" {
					t.Errorf("%s of %q = %v; want SQLSTATE 42501 (insufficient_privilege)", how, sql, err)
				}
			}
		}
		for _, sql := range statementForms {
			for how, run := range bodyRunners(sql) {
				if err := e.db.WithTenant(ctx, e.a, run); !errors.Is(err, ErrSharedChannel) {
					t.Errorf("%s of %q = %v; want ErrSharedChannel", how, sql, err)
				}
			}
		}
		// The same holds on the platform entry point.
		err := e.db.WithPlatform(ctx, "test: shared channel", func(ctx context.Context, tx Tx) error {
			_, err := tx.Exec(ctx, `NOTIFY c`)
			return err
		})
		if !errors.Is(err, ErrSharedChannel) {
			t.Errorf("NOTIFY on WithPlatform = %v; want ErrSharedChannel", err)
		}
		// Nothing was left behind: no advisory lock on any connection, and the store still opens.
		admin, err := e.d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer admin.Close(ctx)
		var locks int
		if err := admin.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`).Scan(&locks); err != nil || locks != 0 {
			t.Errorf("advisory locks after the refused calls = %d, %v; want 0", locks, err)
		}
		db, err := Open(ctx, Config{DSN: e.d.AppDSN()})
		if err != nil {
			t.Fatalf("Open after the refused calls: %v", err)
		}
		db.Close()
	})
}

func bodyRunners(sql string) map[string]func(ctx context.Context, tx Tx) error {
	return map[string]func(ctx context.Context, tx Tx) error{
		"Exec": func(ctx context.Context, tx Tx) error { _, err := tx.Exec(ctx, sql); return err },
		"Query": func(ctx context.Context, tx Tx) error {
			rows, err := tx.Query(ctx, sql)
			if err == nil {
				rows.Close()
				err = rows.Err()
			}
			return err
		},
		"QueryRow": func(ctx context.Context, tx Tx) error { var x any; return tx.QueryRow(ctx, sql).Scan(&x) },
	}
}

// Acceptance 5: what the product relies on keeps working with the channels closed.
func TestSharedChannelProtectionKeepsLegitimateUses(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s, Config{MaxConns: 1})
		ctx := context.Background()

		// Transaction-level advisory locks, from the body and from a trigger running as the runtime role.
		if err := e.d.ExecOwner(ctx, `CREATE FUNCTION public.items_lock() RETURNS trigger LANGUAGE plpgsql AS $f$
			BEGIN PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id::text, 0)); RETURN NEW; END $f$;
			CREATE TRIGGER items_lock BEFORE INSERT ON public.items FOR EACH ROW EXECUTE FUNCTION public.items_lock()`); err != nil {
			t.Fatal(err)
		}
		err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx Tx) error {
			for _, q := range []string{
				`SELECT pg_advisory_xact_lock(1)`,
				`SELECT pg_advisory_xact_lock(1, 2)`,
				`SELECT pg_advisory_xact_lock_shared(3)`,
				`SELECT pg_try_advisory_xact_lock(4)`,
				`SELECT pg_try_advisory_xact_lock_shared(5)`,
			} {
				if _, err := tx.Exec(ctx, q); err != nil {
					return err
				}
			}
			return insert(ctx, tx, e.a, "fires the trigger")
		})
		if err != nil {
			t.Fatalf("transaction-level advisory locks and a trigger that takes one: %v", err)
		}

		// The migration runner's session lock, as the migration role.
		c, err := e.d.Owner(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(ctx)
		var ok bool
		if _, err := c.Exec(ctx, `SELECT pg_advisory_lock($1)`, int64(0x6469716d69677274)); err != nil {
			t.Fatalf("the migration role's session lock: %v", err)
		}
		if err := c.QueryRow(ctx, `SELECT pg_advisory_unlock($1)`, int64(0x6469716d69677274)).Scan(&ok); err != nil || !ok {
			t.Fatalf("unlock = %v, %v", ok, err)
		}

		// Ordinary tenant work and UNLISTEN-free statements are untouched.
		if err := e.db.WithTenant(ctx, e.b, func(ctx context.Context, tx Tx) error { return insert(ctx, tx, e.b, "b") }); err != nil {
			t.Fatal(err)
		}
	})
}

// Acceptance 4 (runtime side): a database where the revoke was left out, or was undone, stops the server.
func TestOpenRefusesRuntimeRoleWithChannelFunctions(t *testing.T) {
	for _, b := range storetest.ChannelBreaches() {
		t.Run(b.Name, func(t *testing.T) {
			storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
				d := s.NewDatabase(t)
				d.Migrate(t)
				d.Break(t, b)
				db, err := Open(context.Background(), Config{DSN: d.AppDSN()})
				if err == nil {
					db.Close()
				}
				if !errors.Is(err, ErrPrivilegedRole) {
					t.Fatalf("Open under %q = %v; want ErrPrivilegedRole", b.Name, err)
				}
			})
		})
	}
}
