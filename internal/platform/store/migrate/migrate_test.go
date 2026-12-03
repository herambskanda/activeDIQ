package migrate_test

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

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

// spy records what the runner executes outside a file's transaction, and can fail one statement once.
type spy struct {
	migrate.Conn
	execs    []string
	failOnce string
}

func (s *spy) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	s.execs = append(s.execs, sql)
	if sql == s.failOnce {
		s.failOnce = ""
		return pgconn.CommandTag{}, errors.New("injected failure")
	}
	return s.Conn.Exec(ctx, sql, args...)
}

func (s *spy) ran(prefix string) (out []string) {
	for _, q := range s.execs {
		if strings.HasPrefix(q, prefix) {
			out = append(out, q)
		}
	}
	return out
}

func TestRunExecutesEveryAfterStatementOfTheProductMigrations(t *testing.T) {
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, n := range names { // fs.Glob returns names in order
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, migrations.After(string(b))...)
	}
	if len(want) == 0 {
		t.Fatal("no product migration has an after statement: this test proves nothing")
	}
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		db := s.NewDatabase(t)
		c := &spy{Conn: owner(t, db)}
		if _, err := migrate.Run(context.Background(), c, migrations.FS, quiet); err != nil {
			t.Fatal(err)
		}
		if got := c.ran("VACUUM"); !slices.Equal(got, want) {
			t.Fatalf("after statements run: %q, want %q", got, want)
		}
		pending, err := db.OwnerStrings(context.Background(), `SELECT name FROM schema_migrations WHERE NOT after_done`)
		if err != nil || len(pending) != 0 {
			t.Fatalf("files still waiting for their after statements: %v %v", pending, err)
		}
	})
}

func TestAFailedAfterStatementIsRunAgainByTheNextRun(t *testing.T) {
	fsys := fstest.MapFS{
		"0001_a.sql": {Data: []byte("CREATE TABLE a (x int);\n-- after: VACUUM (ANALYZE) public.a\n")},
		"0002_b.sql": {Data: []byte("CREATE TABLE b (x int);\n")},
	}
	const vacuum = "VACUUM (ANALYZE) public.a"
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		db := s.NewDatabase(t)
		c := &spy{Conn: owner(t, db), failOnce: vacuum}
		if _, err := migrate.Run(ctx, c, fsys, quiet); err == nil || !strings.Contains(err.Error(), "after statement") {
			t.Fatalf("a failed after statement must fail the run, got %v", err)
		}
		if got := recorded(t, db); !slices.Equal(got, []string{"0001_a.sql"}) {
			t.Fatalf("recorded %v: the committed file only, and nothing after the failure", got)
		}
		c.execs = nil
		res, err := migrate.Run(ctx, c, fsys, quiet)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(c.ran("VACUUM"), []string{vacuum}) || !slices.Equal(res.Applied, []string{"0002_b.sql"}) || res.Skipped != 1 {
			t.Fatalf("second run: vacuum %q, result %+v", c.ran("VACUUM"), res)
		}
		c.execs = nil
		if _, err := migrate.Run(ctx, c, fsys, quiet); err != nil || len(c.ran("VACUUM")) != 0 {
			t.Fatalf("third run repeats nothing: %q %v", c.ran("VACUUM"), err)
		}
	})
}

// The two static checks let apply and runAfter execute a `script`'s text without it being a constant. That is
// safe only while a script can hold nothing but a migration file's own text, so only load may fill one in.
func TestOnlyLoadMakesAScript(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	fills := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range parsed.Decls {
			where := "package level"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where = fn.Name.Name
			}
			bad := func(n ast.Node, what string) {
				fills++
				if where != "load" {
					t.Errorf("%s: %s in %s: only load may fill a script", fset.Position(n.Pos()), what, where)
				}
			}
			isScript := func(e ast.Expr) bool { id, ok := e.(*ast.Ident); return ok && id.Name == "script" }
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if isScript(x.Type) && len(x.Elts) > 0 {
						bad(x, "a script literal")
					}
					if a, ok := x.Type.(*ast.ArrayType); ok && isScript(a.Elt) && len(x.Elts) > 0 {
						bad(x, "a list of scripts")
					}
				case *ast.CallExpr:
					if isScript(x.Fun) {
						bad(x, "a conversion to script")
					}
				case *ast.AssignStmt:
					for _, l := range x.Lhs {
						if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "text" {
							bad(x, "an assignment to .text")
						}
					}
				case *ast.UnaryExpr:
					if s, ok := x.X.(*ast.SelectorExpr); ok && x.Op == token.AND && s.Sel.Name == "text" {
						bad(x, "the address of .text")
					}
				}
				return true
			})
		}
	}
	if fills != 2 {
		t.Errorf("found %d places that fill a script, want the 2 in load: this guard no longer sees them", fills)
	}
}
