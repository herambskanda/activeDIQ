package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// storedSettings lists what pg_db_role_setting holds for the runtime role, read as the owner.
func storedSettings(t *testing.T, e *env) []string {
	t.Helper()
	got, err := e.d.OwnerStrings(context.Background(), `SELECT c FROM pg_db_role_setting s, unnest(s.setconfig) c
		WHERE s.setrole = (SELECT oid FROM pg_roles WHERE rolname = 'activediq_app')`)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// resetRoleSettings clears every stored setting of the runtime role as the administrator. Roles are
// cluster-wide and the test server is shared, so a test that stores one must not leave it behind.
func resetRoleSettings(t *testing.T, e *env) {
	t.Helper()
	ctx := context.Background()
	admin, err := e.d.Admin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(ctx)
	if _, err := admin.Exec(ctx, `ALTER ROLE activediq_app RESET ALL`); err != nil {
		t.Fatal(err)
	}
}

// sessionDefaults reads what a brand-new connection of db starts with.
func sessionDefaults(t *testing.T, db *DB) map[string]string {
	t.Helper()
	ctx := context.Background()
	db.pool.Reset() // closes idle connections, so the next transaction opens a new one
	out := map[string]string{}
	err := db.WithPlatform(ctx, "test: read the session defaults of a new connection", func(ctx context.Context, tx Tx) error {
		for _, p := range pinnedSession {
			var v string
			if err := tx.QueryRow(ctx, `SELECT current_setting($1)`, p.name).Scan(&v); err != nil {
				return err
			}
			out[p.name] = v
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// T-1333 acceptance 1: a body cannot store a role, user or database setting or a password. Every form is
// refused before it reaches the server, whichever way it is sent, the role ends with no stored setting
// and the next new connection has the default search_path.
func TestBodyCannotChangeStoredSettings(t *testing.T) {
	attacks := []string{
		`ALTER ROLE CURRENT_USER SET search_path = pg_catalog, information_schema`,
		`ALTER USER CURRENT_USER SET standard_conforming_strings = off`,
		`ALTER ROLE activediq_app IN DATABASE postgres SET default_transaction_read_only = on`,
		`ALTER ROLE CURRENT_USER PASSWORD 'hunter2'`,
		`ALTER ROLE CURRENT_USER RESET ALL`,
		`ALTER DATABASE postgres SET search_path = pg_catalog`,
		`ALTER SYSTEM SET work_mem = '1GB'`,
		`ALTER/**/ROLE CURRENT_USER SET row_security = off`,
		"SELECT 1; ALTER ROLE CURRENT_USER SET search_path = pg_catalog",
		`SELECT $$ -- $$; ALTER ROLE CURRENT_USER SET search_path = pg_catalog`,
		`DO $$ BEGIN EXECUTE 'ALTER ROLE ' || current_user || ' SET search_path = pg_catalog'; END $$`,
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s, Config{MaxConns: 1})
		ctx := context.Background()
		t.Cleanup(func() { resetRoleSettings(t, e) }) // should the guard fail, do not poison the next test
		for _, sql := range attacks {
			for how, run := range map[string]func(ctx context.Context, tx Tx) error{
				"Exec": func(ctx context.Context, tx Tx) error { _, err := tx.Exec(ctx, sql); return err },
				"Query": func(ctx context.Context, tx Tx) error {
					rows, err := tx.Query(ctx, sql)
					if err == nil {
						rows.Close()
					}
					return err
				},
				"QueryRow": func(ctx context.Context, tx Tx) error { var x any; return tx.QueryRow(ctx, sql).Scan(&x) },
			} {
				if err := e.db.WithTenant(ctx, e.a, run); !errors.Is(err, ErrServerSettings) {
					t.Errorf("%s of %q = %v; want ErrServerSettings", how, sql, err)
				}
			}
		}
		if got := storedSettings(t, e); len(got) != 0 {
			t.Fatalf("the runtime role has stored settings %v after the attacks; want none", got)
		}
		if got := sessionDefaults(t, e.db)["search_path"]; got != `"$user", public` {
			t.Errorf("a new connection has search_path %q; want the default", got)
		}
		// The guard does not touch ordinary SQL, including ON CONFLICT ... DO.
		err := e.db.WithTenant(ctx, e.a, func(ctx context.Context, tx Tx) error {
			for i := 0; i < 2; i++ {
				if _, err := tx.Exec(ctx, `INSERT INTO public.items (tenant_id, id, label) VALUES ($1::uuid, '00000000-0000-0000-0000-000000000001', 'x') ON CONFLICT (tenant_id, id) DO NOTHING`, e.a.String()); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ordinary statement refused: %v", err)
		}
	})
}

// Why the guard alone is not enough, and what is: the server lets the role store its own settings, so
// a statement that gets past the guard (a function a module installs, a bug) succeeds; Open then refuses to
// start, and an administrator's ALTER ROLE or ALTER DATABASE default cannot change a new connection,
// because the pinned startup parameters win. T-1333 acceptance 2.
func TestOpenRefusesRoleWithStoredSettings(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s, Config{MaxConns: 1})
		ctx := context.Background()
		t.Cleanup(func() { resetRoleSettings(t, e) })
		// Past the guard: a raw connection, which product code cannot get.
		c, err := e.d.App(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Exec(ctx, `ALTER ROLE CURRENT_USER SET search_path = pg_catalog, information_schema`); err != nil {
			t.Fatalf("the premise of T-1333 no longer holds (the server refused the self-ALTER): %v", err)
		}
		c.Close(ctx)
		if got := storedSettings(t, e); len(got) != 1 {
			t.Fatalf("stored settings = %v; want the one just set", got)
		}
		// Pinned startup parameters win over the stored role default.
		if got := sessionDefaults(t, e.db)["search_path"]; got != `"$user", public` {
			t.Errorf("a new connection has search_path %q; want the pinned default", got)
		}
		db, err := Open(ctx, Config{DSN: e.d.AppDSN()})
		if err == nil {
			db.Close()
		}
		if !errors.Is(err, ErrRoleSettings) {
			t.Fatalf("Open with a stored role setting = %v; want ErrRoleSettings", err)
		}
		if !strings.Contains(err.Error(), "search_path") || strings.Contains(err.Error(), "pg_catalog") {
			t.Errorf("the error should name the parameter and not echo its value: %v", err)
		}
		// An administrator clears it and Open starts again.
		resetRoleSettings(t, e)
		db, err = Open(ctx, Config{DSN: e.d.AppDSN()})
		if err != nil {
			t.Fatalf("Open after RESET ALL: %v", err)
		}
		db.Close()
	})
}

// A default stored for the database, or for the role in a database, cannot reach a new connection:
// every pinned parameter keeps its value.
func TestPinnedParametersBeatStoredDefaults(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s, Config{MaxConns: 1})
		ctx := context.Background()
		admin, err := e.d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer admin.Close(ctx)
		for _, sql := range []string{
			`ALTER DATABASE ` + pgx.Identifier{e.d.Name}.Sanitize() + ` SET search_path = pg_catalog`,
			`ALTER DATABASE ` + pgx.Identifier{e.d.Name}.Sanitize() + ` SET standard_conforming_strings = off`,
			`ALTER DATABASE ` + pgx.Identifier{e.d.Name}.Sanitize() + ` SET default_transaction_read_only = on`,
			`ALTER DATABASE ` + pgx.Identifier{e.d.Name}.Sanitize() + ` SET backslash_quote = on`,
			`ALTER DATABASE ` + pgx.Identifier{e.d.Name}.Sanitize() + ` SET row_security = off`,
		} {
			if _, err := admin.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
		got := sessionDefaults(t, e.db)
		for _, p := range pinnedSession {
			want := p.value
			if p.name == "search_path" {
				want = `"$user", public`
			}
			if got[p.name] != want {
				t.Errorf("%s on a new connection = %q; want %q", p.name, got[p.name], want)
			}
		}
	})
}

// Open refuses a DSN that sets a pinned parameter, in the DSN or in its options, before any connection.
func TestOpenRefusesPinnedParameterInDSN(t *testing.T) {
	for _, dsn := range []string{
		"postgres://u:p@localhost/db?search_path=pg_catalog",
		"postgres://u:p@localhost/db?standard_conforming_strings=off",
		"postgres://u:p@localhost/db?options=-c%20row_security%3Doff",
		"host=localhost user=u dbname=db default_transaction_read_only=on",
	} {
		db, err := Open(context.Background(), Config{DSN: dsn})
		if err == nil {
			db.Close()
		}
		if !errors.Is(err, ErrSessionSettingInDSN) {
			t.Errorf("Open(%q) = %v; want ErrSessionSettingInDSN", dsn, err)
		}
	}
}
