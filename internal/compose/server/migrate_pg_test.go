package server

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/migrate"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

func migrateEnv(dsn string) func(string) string {
	return func(k string) string {
		if k == EnvMigrateDSN {
			return dsn
		}
		return ""
	}
}

func publicObjects(t *testing.T, db *storetest.Database) string {
	t.Helper()
	got, err := db.OwnerStrings(context.Background(),
		`SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public')::text
		      || '/' || (SELECT count(*) FROM pg_extension WHERE extname = 'pg_trgm')::text`)
	if err != nil || len(got) != 1 {
		t.Fatal(err)
	}
	return got[0]
}

// T-1316 AC1: a server pointed at a PostgreSQL without pg_trgm applies no migration, fails, and says why.
func TestMigrateRefusesWithoutPgTrgmAndAppliesNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		db := s.NewDatabase(t)
		before := publicObjects(t, db)
		var out, errOut bytes.Buffer
		err := migrateWith(context.Background(), nil, migrateEnv(db.OwnerDSN()), &out, &errOut,
			func(c migrate.Conn) migrate.Conn { return storetest.NoPgTrgm(c) })
		if !errors.Is(err, ErrMigrationRefused) {
			t.Fatalf("err = %v, want ErrMigrationRefused (a non-nil error is the non-zero exit)", err)
		}
		msg := errOut.String()
		for _, want := range []string{"pg_trgm", "contrib", "What to do:", "Nothing has been changed"} {
			if !strings.Contains(msg, want) {
				t.Errorf("stderr lacks %q:\n%s", want, msg)
			}
		}
		if strings.Contains(msg, db.OwnerDSN()) || strings.Contains(msg, "password") {
			t.Errorf("stderr leaks the connection string:\n%s", msg)
		}
		if out.Len() != 0 {
			t.Errorf("stdout must be empty on refusal: %q", out.String())
		}
		if after := publicObjects(t, db); after != before {
			t.Fatalf("database changed: %s -> %s", before, after)
		}
	})
}

func TestMigrateRefusesANonUTF8Database(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		db := s.NewLatin1Database(t)
		var out, errOut bytes.Buffer
		err := Migrate(context.Background(), nil, migrateEnv(db.OwnerDSN()), &out, &errOut)
		if !errors.Is(err, ErrMigrationRefused) || !strings.Contains(errOut.String(), "LATIN1") {
			t.Fatalf("err = %v, stderr = %s", err, errOut.String())
		}
		if got := publicObjects(t, db); got != "0/0" {
			t.Fatalf("database changed: %s", got)
		}
	})
}

// A passing database migrates, the runtime role can then open the store on it, and a second run is a no-op.
func TestMigrateAppliesThenIsIdempotent(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db := s.NewDatabase(t)
		var out, errOut bytes.Buffer
		if err := Migrate(ctx, nil, migrateEnv(db.OwnerDSN()), &out, &errOut); err != nil {
			t.Fatalf("%v\n%s", err, errOut.String())
		}
		if !strings.Contains(out.String(), "applied 0001_tenant_tenants.sql") {
			t.Errorf("stdout = %s", out.String())
		}
		rt, err := store.Open(ctx, store.Config{DSN: db.AppDSN()})
		if err != nil {
			t.Fatalf("the runtime role cannot use the migrated database: %v", err)
		}
		rt.Close()

		out.Reset()
		if err := Migrate(ctx, nil, migrateEnv(db.OwnerDSN()), &out, &errOut); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "0 applied") || strings.Contains(out.String(), "applied 0001") {
			t.Errorf("second run stdout = %s", out.String())
		}
	})
}

func TestMigrateNeedsTheMigrationDSNAndNoArguments(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := Migrate(context.Background(), nil, migrateEnv(""), &out, &errOut); !errors.Is(err, ErrNoMigrateDSN) {
		t.Fatalf("err = %v", err)
	}
	// A bare argument could be a typed connection string: it is refused without being echoed.
	err := Migrate(context.Background(), []string{"host=db password=hunter2"}, migrateEnv("x"), &out, &errOut)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
}

func TestMigrateRefusesAnUnparseableDSNWithoutEchoingIt(t *testing.T) {
	var out, errOut bytes.Buffer
	err := Migrate(context.Background(), nil, migrateEnv("postgres://u:hunter2@[bad"), &out, &errOut)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
}
