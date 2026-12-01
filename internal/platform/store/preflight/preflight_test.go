package preflight_test

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/platform/store/preflight"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/migrations"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

// rows answers the preflight queries in order from canned values: no database, so the branches that
// a real server cannot be put into (a superuser-only extension) are still pinned.
type rows struct {
	version                           int
	available, installed, creatable   bool
	super                             bool
	encoding, provider, ctype, locale string
	loRole, loFunc                    string
	exposed                           string // channel functions the runtime role can execute
	cannotLock                        bool   // the migration role cannot execute pg_advisory_lock(bigint)
}

type row struct{ vals []any }

func (r row) Scan(dest ...any) error {
	for i, d := range dest {
		switch p := d.(type) {
		case *int:
			*p = r.vals[i].(int)
		case *bool:
			*p = r.vals[i].(bool)
		case *string:
			*p = r.vals[i].(string)
		}
	}
	return nil
}

func (f rows) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "pg_notify"):
		return row{[]any{f.exposed, map[bool]string{true: "false", false: "true"}[f.cannotLock]}}
	case strings.Contains(sql, "server_version_num"):
		return row{[]any{f.version}}
	case strings.Contains(sql, "pg_available_extensions"):
		return row{[]any{f.available, f.installed, f.creatable, f.super}}
	case strings.Contains(sql, "has_function_privilege"):
		return row{[]any{f.loRole, f.loFunc}}
	default:
		return row{[]any{f.encoding, f.provider, f.ctype, f.locale}}
	}
}

func good() rows {
	return rows{version: 160014, available: true, creatable: true, encoding: "UTF8", provider: "c", ctype: "en_US.utf8"}
}

func refusalCodes(t *testing.T, err error) []preflight.Code {
	t.Helper()
	var out []preflight.Code
	for _, e := range unwrapAll(err) {
		var r *preflight.Refusal
		if !errors.As(e, &r) {
			t.Fatalf("not a Refusal: %v", e)
		}
		out = append(out, r.Code)
	}
	return out
}

func unwrapAll(err error) []error {
	if err == nil {
		return nil
	}
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return j.Unwrap()
	}
	return []error{err}
}

func TestCheckBranches(t *testing.T) {
	ctx := context.Background()
	t.Run("an exposed channel function is refused, naming it and the fix", func(t *testing.T) {
		f := good()
		f.exposed = "pg_notify(text,text), pg_try_advisory_lock(bigint)"
		_, err := preflight.Check(ctx, f)
		if c := refusalCodes(t, err); len(c) != 1 || c[0] != preflight.CodeSharedChannels {
			t.Fatalf("codes = %v (%v)", c, err)
		}
		for _, want := range []string{"pg_notify(text,text)", "REVOKE ALL ON FUNCTION", "FROM PUBLIC", "Nothing has been changed"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("message lacks %q: %v", want, err)
			}
		}
	})
	t.Run("a migration role without the session lock is refused", func(t *testing.T) {
		f := good()
		f.cannotLock = true
		_, err := preflight.Check(ctx, f)
		if c := refusalCodes(t, err); len(c) != 1 || c[0] != preflight.CodeSharedChannels {
			t.Fatalf("codes = %v (%v)", c, err)
		}
		if !strings.Contains(err.Error(), "GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint)") {
			t.Errorf("message lacks the grant: %v", err)
		}
	})
	t.Run("passes", func(t *testing.T) {
		rep, err := preflight.Check(ctx, good())
		if err != nil || len(rep.Warnings) != 0 {
			t.Fatalf("err=%v warnings=%v", err, rep.Warnings)
		}
	})
	t.Run("missing extension names pg_trgm and the contrib package", func(t *testing.T) {
		f := good()
		f.available, f.creatable = false, false
		_, err := preflight.Check(ctx, f)
		if c := refusalCodes(t, err); len(c) != 1 || c[0] != preflight.CodeExtensionMissing {
			t.Fatalf("codes = %v", c)
		}
		for _, want := range []string{"pg_trgm", "contrib", "allow-list", "Nothing has been changed"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("message lacks %q: %v", want, err)
			}
		}
	})
	t.Run("already installed passes even if the package is gone", func(t *testing.T) {
		f := good()
		f.available, f.installed, f.creatable = false, true, false
		if _, err := preflight.Check(ctx, f); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("superuser-only extension and a plain owner is refused", func(t *testing.T) {
		f := good()
		f.creatable = false
		_, err := preflight.Check(ctx, f)
		if c := refusalCodes(t, err); len(c) != 1 || c[0] != preflight.CodeExtensionNotCreatable {
			t.Fatalf("codes = %v (%v)", c, err)
		}
		f.super = true
		if _, err := preflight.Check(ctx, f); err != nil {
			t.Fatalf("a superuser owner can create it: %v", err)
		}
	})
	t.Run("non-UTF8 is refused and reported with the extension problem", func(t *testing.T) {
		f := good()
		f.available, f.creatable, f.encoding = false, false, "LATIN1"
		_, err := preflight.Check(ctx, f)
		c := refusalCodes(t, err)
		if len(c) != 2 || c[0] != preflight.CodeExtensionMissing || c[1] != preflight.CodeEncoding {
			t.Fatalf("codes = %v", c)
		}
	})
	t.Run("a runtime role that can EXECUTE a large-object function is refused with the revoke", func(t *testing.T) {
		f := good()
		f.loRole, f.loFunc = preflight.RuntimeRole, "pg_catalog.lo_create(oid)"
		_, err := preflight.Check(ctx, f)
		if c := refusalCodes(t, err); len(c) != 1 || c[0] != preflight.CodeLargeObjects {
			t.Fatalf("codes = %v (%v)", c, err)
		}
		for _, want := range []string{"lo_create(oid)", "superuser", preflight.RevokeLargeObjectsSQL, "Nothing has been changed"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("message lacks %q: %v", want, err)
			}
		}
		f.loRole = "some_group"
		if _, err := preflight.Check(ctx, f); err == nil || !strings.Contains(err.Error(), "membership in some_group") {
			t.Fatalf("a grant through a membership must name the role: %v", err)
		}
	})
	t.Run("C and POSIX ctype warn, never refuse", func(t *testing.T) {
		for _, c := range []struct{ provider, ctype, locale string }{{"c", "C", ""}, {"c", "POSIX", ""}, {"b", "C.UTF-8", "C"}} {
			f := good()
			f.provider, f.ctype, f.locale = c.provider, c.ctype, c.locale
			f.version = 180000
			rep, err := preflight.Check(ctx, f)
			if err != nil || len(rep.Warnings) != 1 {
				t.Fatalf("%+v: err=%v warnings=%v", c, err, rep.Warnings)
			}
		}
		f := good()
		f.provider, f.ctype, f.locale, f.version = "b", "C.UTF-8", "C.UTF-8", 180000
		if rep, err := preflight.Check(ctx, f); err != nil || len(rep.Warnings) != 0 {
			t.Fatalf("builtin C.UTF-8 must pass quietly: err=%v warnings=%v", err, rep.Warnings)
		}
	})
}

// renameExt answers the catalog queries on a real server as if the extension had another name, which is
// what a PostgreSQL without the contrib package looks like to the preflight (AC1's "stubbed catalog query").
type renameExt struct{ *pgx.Conn }

func (r renameExt) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if len(args) == 1 && args[0] == preflight.Extension {
		args = []any{"pg_trgm_not_shipped"}
	}
	return r.Conn.QueryRow(ctx, sql, args...)
}

func objectCount(t *testing.T, db *storetest.Database) string {
	t.Helper()
	got, err := db.OwnerStrings(context.Background(),
		`SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public')::text
		      || '/' || (SELECT count(*) FROM pg_extension WHERE extname = 'pg_trgm')::text`)
	if err != nil || len(got) != 1 {
		t.Fatal(err)
	}
	return got[0]
}

// The runbook's SQL is what an administrator pastes, so it must be the statement the tests prove.
func TestUpgradeRunbookQuotesTheRevoke(t *testing.T) {
	b, err := os.ReadFile("../../../../knowledge/development/runbooks/upgrade.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), preflight.RevokeLargeObjectsSQL) {
		t.Fatal("runbooks/upgrade.md does not quote preflight.RevokeLargeObjectsSQL")
	}
}

// The backup step must keep the key material out of the database backup set (TM-TB5-T4); a whole-install
// archive beside the backup hands over the directory credentials.
func TestUpgradeRunbookKeepsKeysOutOfTheBackup(t *testing.T) {
	b, err := os.ReadFile("../../../../knowledge/development/runbooks/upgrade.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"TM-TB5-T4", "ACTIVEDIQ_KEK_DIR", "ACTIVEDIQ_KEK_PASSPHRASE_FILE", "same backup set", "KEK that was in force"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("runbooks/upgrade.md backup step no longer mentions %q", want)
		}
	}
}

func TestRealServers(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()

		t.Run("pinned image passes and CREATE EXTENSION works as the non-superuser owner", func(t *testing.T) {
			db := s.NewDatabase(t)
			c, err := db.Owner(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			rep, err := preflight.Check(ctx, c)
			if err != nil {
				t.Fatalf("preflight refused the pinned image: %v", err)
			}
			if rep.Encoding != "UTF8" {
				t.Errorf("encoding = %q", rep.Encoding)
			}
			t.Logf("server_version_num=%d warnings=%v", rep.ServerVersionNum, rep.Warnings)
			if _, err := c.Exec(ctx, `CREATE EXTENSION IF NOT EXISTS pg_trgm`); err != nil {
				t.Fatalf("CREATE EXTENSION as the owner: %v", err)
			}
		})

		t.Run("an absent pg_trgm refuses and leaves the database unchanged", func(t *testing.T) {
			db := s.NewDatabase(t)
			before := objectCount(t, db)
			c, err := db.Owner(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			_, err = preflight.Check(ctx, renameExt{c})
			if cs := refusalCodes(t, err); len(cs) != 1 || cs[0] != preflight.CodeExtensionMissing {
				t.Fatalf("err = %v", err)
			}
			if after := objectCount(t, db); after != before {
				t.Fatalf("database changed: %s -> %s", before, after)
			}
		})
	})
}

func adminExec(t *testing.T, db *storetest.Database, stmts ...string) {
	t.Helper()
	ctx := context.Background()
	c, err := db.Admin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	for _, s := range stmts {
		if _, err := c.Exec(ctx, s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// T-1352 on upgrade: an install migrated before the revoke existed has 0001 recorded, so only the preflight
// can stop the run before 0002.. apply and the server then refuses to start.
func TestLargeObjectGrantRefusedBeforeMigrating(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		check := func(t *testing.T, db *storetest.Database) error {
			t.Helper()
			c, err := db.Owner(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			_, err = preflight.Check(ctx, c)
			return err
		}
		t.Run("stock PUBLIC grant is refused, and the documented revoke clears it", func(t *testing.T) {
			db := s.NewDatabase(t)
			adminExec(t, db, `GRANT EXECUTE ON FUNCTION pg_catalog.lo_create(oid) TO PUBLIC`)
			before := objectCount(t, db)
			err := db.Apply(ctx, migrations.FS)
			if cs := refusalCodes(t, err); len(cs) != 1 || cs[0] != preflight.CodeLargeObjects {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(err.Error(), "lo_create(oid)") {
				t.Errorf("refusal does not name the function: %v", err)
			}
			if after := objectCount(t, db); after != before {
				t.Fatalf("a refused Apply changed the database: %s -> %s", before, after)
			}
			adminExec(t, db, preflight.RevokeLargeObjectsSQL)
			if err := check(t, db); err != nil {
				t.Fatalf("after the documented revoke: %v", err)
			}
		})
		t.Run("a grant through a membership WITH INHERIT FALSE is refused and names the role", func(t *testing.T) {
			db := s.NewDatabase(t)
			adminExec(t, db, `CREATE ROLE adq_pf_lo NOLOGIN`,
				`GRANT EXECUTE ON FUNCTION pg_catalog.lowrite(integer, bytea) TO adq_pf_lo`,
				`GRANT adq_pf_lo TO `+preflight.RuntimeRole+` WITH INHERIT FALSE`)
			t.Cleanup(func() {
				adminExec(t, db, `REVOKE EXECUTE ON FUNCTION pg_catalog.lowrite(integer, bytea) FROM adq_pf_lo`, `DROP ROLE adq_pf_lo`)
			})
			err := check(t, db)
			if cs := refusalCodes(t, err); len(cs) != 1 || cs[0] != preflight.CodeLargeObjects {
				t.Fatalf("err = %v", err)
			}
			if !strings.Contains(err.Error(), "adq_pf_lo") {
				t.Errorf("refusal does not name the role: %v", err)
			}
		})
	})
}

// T-2558: a database where the installer's revoke is missing, or the migration role cannot take its session lock,
// is refused before anything is created; Apply refuses it too.
func TestRealServersRefuseOpenChannels(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		for _, b := range storetest.ChannelBreaches() {
			t.Run(b.Name, func(t *testing.T) {
				db := s.NewDatabase(t)
				db.Break(t, b)
				c, err := db.Owner(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close(ctx)
				_, err = preflight.Check(ctx, c)
				if cs := refusalCodes(t, err); len(cs) != 1 || cs[0] != preflight.CodeSharedChannels {
					t.Fatalf("Check = %v; want one %s refusal", err, preflight.CodeSharedChannels)
				}
				if aerr := db.Apply(ctx, migrations.FS); aerr == nil || objectCount(t, db) != "0/0" {
					t.Fatalf("Apply on a database with the channel open = %v, objects %s; want a refusal and nothing created", aerr, objectCount(t, db))
				}
			})
		}
		t.Run("migration role without the session lock", func(t *testing.T) {
			db := s.NewDatabase(t)
			db.Break(t, storetest.Breach{
				Setup:    []string{`REVOKE EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) FROM activediq_owner`},
				Teardown: []string{`GRANT EXECUTE ON FUNCTION pg_catalog.pg_advisory_lock(bigint) TO activediq_owner`},
			})
			c, err := db.Owner(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close(ctx)
			_, err = preflight.Check(ctx, c)
			if cs := refusalCodes(t, err); len(cs) != 1 || cs[0] != preflight.CodeSharedChannels {
				t.Fatalf("Check = %v; want one %s refusal", err, preflight.CodeSharedChannels)
			}
		})
	})
}

func TestApplyAppliesNothingWhenRefused(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db := s.NewLatin1Database(t)
		err := db.Apply(ctx, migrations.FS)
		if cs := refusalCodes(t, err); len(cs) != 1 || cs[0] != preflight.CodeEncoding {
			t.Fatalf("err = %v", err)
		}
		if got := objectCount(t, db); got != "0/0" {
			t.Fatalf("a refused Apply changed the database: %s", got)
		}
		// A passing database still migrates through the same Apply.
		ok := s.NewDatabase(t)
		if err := ok.Apply(ctx, fstest.MapFS{"0001_x.sql": {Data: []byte(`CREATE TABLE t (id int)`)}}); err != nil {
			t.Fatal(err)
		}
	})
}
