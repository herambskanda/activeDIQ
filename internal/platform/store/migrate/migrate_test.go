package migrate_test

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/platform/store/migrate"
	"github.com/skenzeriq/activediq/internal/platform/store/preflight"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/migrations"
)

func TestMain(m *testing.M) { os.Exit(storetest.Main(m)) }

var quiet = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))

func owner(t *testing.T, db *storetest.Database) *pgx.Conn {
	t.Helper()
	c, err := db.Owner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// objects counts what a run could have created, including the bookkeeping table.
func objects(t *testing.T, db *storetest.Database) string {
	t.Helper()
	got, err := db.OwnerStrings(context.Background(),
		`SELECT (SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public')::text
		      || '/' || (SELECT count(*) FROM pg_extension WHERE extname = 'pg_trgm')::text`)
	if err != nil || len(got) != 1 {
		t.Fatal(err)
	}
	return got[0]
}

func recorded(t *testing.T, db *storetest.Database) []string {
	t.Helper()
	got, err := db.OwnerStrings(context.Background(), `SELECT name FROM schema_migrations ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func TestRunAppliesTheProductMigrationsOnceAndOnlyOnce(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db := s.NewDatabase(t)
		c := owner(t, db)

		first, err := migrate.Run(ctx, c, migrations.FS, quiet)
		if err != nil {
			t.Fatal(err)
		}
		all, _ := migrations.FS.ReadDir(".")
		var want int
		for _, e := range all {
			if strings.HasSuffix(e.Name(), ".sql") {
				want++
			}
		}
		if len(first.Applied) != want || first.Skipped != 0 {
			t.Fatalf("first run applied %d skipped %d, want %d / 0", len(first.Applied), first.Skipped, want)
		}
		if got := recorded(t, db); len(got) != want {
			t.Fatalf("schema_migrations has %d rows, want %d", len(got), want)
		}

		again, err := migrate.Run(ctx, c, migrations.FS, quiet)
		if err != nil {
			t.Fatalf("a second run must be a no-op, got %v", err)
		}
		if len(again.Applied) != 0 || again.Skipped != want {
			t.Fatalf("second run applied %v skipped %d", again.Applied, again.Skipped)
		}
	})
}

func TestRefusedPreflightAppliesNothing(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		code := func(err error) preflight.Code {
			t.Helper()
			var r *preflight.Refusal
			if !errors.As(err, &r) {
				t.Fatalf("err = %v, want a preflight refusal", err)
			}
			return r.Code
		}

		t.Run("pg_trgm absent", func(t *testing.T) {
			db := s.NewDatabase(t)
			before := objects(t, db)
			res, err := migrate.Run(ctx, storetest.NoPgTrgm(owner(t, db)), migrations.FS, quiet)
			if code(err) != preflight.CodeExtensionMissing || len(res.Applied) != 0 {
				t.Fatalf("res=%v err=%v", res, err)
			}
			if after := objects(t, db); after != before {
				t.Fatalf("database changed: %s -> %s", before, after)
			}
		})

		t.Run("encoding not UTF8", func(t *testing.T) {
			db := s.NewLatin1Database(t)
			before := objects(t, db)
			_, err := migrate.Run(ctx, owner(t, db), migrations.FS, quiet)
			if code(err) != preflight.CodeEncoding {
				t.Fatalf("err = %v", err)
			}
			if after := objects(t, db); after != before || before != "0/0" {
				t.Fatalf("database changed: %s -> %s", before, after)
			}
		})
	})
}

func TestEditedMigrationStopsTheRun(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db := s.NewDatabase(t)
		c := owner(t, db)
		v1 := fstest.MapFS{"0001_x_a.sql": {Data: []byte(`CREATE TABLE a (id int)`)}}
		if _, err := migrate.Run(ctx, c, v1, quiet); err != nil {
			t.Fatal(err)
		}
		v2 := fstest.MapFS{
			"0001_x_a.sql": {Data: []byte(`CREATE TABLE a (id bigint)`)},
			"0002_x_b.sql": {Data: []byte(`CREATE TABLE b (id int)`)},
		}
		_, err := migrate.Run(ctx, c, v2, quiet)
		if !errors.Is(err, migrate.ErrEdited) {
			t.Fatalf("err = %v, want ErrEdited", err)
		}
		if got := recorded(t, db); len(got) != 1 {
			t.Fatalf("an edited file must stop the run before 0002: %v", got)
		}
	})
}

func TestFailingMigrationLeavesNoHalfAppliedFile(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db := s.NewDatabase(t)
		c := owner(t, db)
		fsys := fstest.MapFS{
			"0001_x_a.sql": {Data: []byte(`CREATE TABLE a (id int)`)},
			"0002_x_b.sql": {Data: []byte(`CREATE TABLE b (id int); CREATE TABLE a (id int)`)}, // second statement fails
		}
		res, err := migrate.Run(ctx, c, fsys, quiet)
		if err == nil || !strings.Contains(err.Error(), "0002_x_b.sql") {
			t.Fatalf("err = %v", err)
		}
		if len(res.Applied) != 1 {
			t.Fatalf("applied = %v", res.Applied)
		}
		if got := recorded(t, db); len(got) != 1 || got[0] != "0001_x_a.sql" {
			t.Fatalf("recorded = %v", got)
		}
		tables, err := db.OwnerStrings(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename = 'b'`)
		if err != nil || len(tables) != 0 {
			t.Fatalf("table b survived the failed file: %v %v", tables, err)
		}
		// Fixed file: the next run applies it whole.
		fsys["0002_x_b.sql"] = &fstest.MapFile{Data: []byte(`CREATE TABLE b (id int)`)}
		res, err = migrate.Run(ctx, c, fsys, quiet)
		if err != nil || len(res.Applied) != 1 || res.Skipped != 1 {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})
}

func TestConcurrentRunnersApplyEachFileOnce(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db := s.NewDatabase(t)
		fsys := fstest.MapFS{"0001_x_a.sql": {Data: []byte(`CREATE TABLE a (id int)`)}}
		var wg sync.WaitGroup
		errs := make([]error, 3)
		applied := make([]int, 3)
		for i := range errs {
			c := owner(t, db)
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, err := migrate.Run(ctx, c, fsys, quiet)
				errs[i], applied[i] = err, len(r.Applied)
			}()
		}
		wg.Wait()
		total := 0
		for i := range errs {
			if errs[i] != nil {
				t.Fatalf("runner %d: %v", i, errs[i])
			}
			total += applied[i]
		}
		if total != 1 {
			t.Fatalf("the file was applied %d times: %v", total, applied)
		}
	})
}
