package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/tools/fitness/safeprim/scan"
)

// The O3 fixtures are a small module that has the same shapes as the repository: a store with a Tx
// interface, a step package whose Step has Tx(), and writers of two config tables (authz_roles,
// authn_accounts). notes is a system table.

const (
	fxStore = `package store

import "context"

type Tx interface {
	Exec(ctx context.Context, sql string, args ...any) error
	Query(ctx context.Context, sql string, args ...any) error
}

type DB struct{}

func (d *DB) InTx(ctx context.Context, f func(Tx) error) error { return f(nil) }
`
	fxStep = `package step

import "` + mod + `/internal/platform/store"

type Step struct{}

func (Step) Tx() store.Tx { return nil }
`
	// rbac: Create is guarded (a); ins is a helper guarded (c); Seed is a system row.
	fxRBAC = `package rbac

import (
	"context"

	"` + mod + `/internal/platform/operation/step"
	"` + mod + `/internal/platform/store"
)

const insertRole = "INSERT INTO " + "authz_roles (id) VALUES ($1)"

func Create(ctx context.Context, s step.Step) error {
	tx := s.Tx()
	return ins(ctx, tx)
}

func ins(ctx context.Context, tx store.Tx) error { return tx.Exec(ctx, insertRole) }

func Seed(ctx context.Context, tx store.Tx) error {
	return tx.Exec(ctx, "INSERT INTO public.authz_roles (id) VALUES ('x') ON CONFLICT (id) DO UPDATE SET id = 'x'")
}

func Read(ctx context.Context, tx store.Tx) error { return tx.Query(ctx, "SELECT id FROM authz_roles") }

func Note(ctx context.Context, tx store.Tx) error { return tx.Exec(ctx, "INSERT INTO notes (id) VALUES ($1)") }
`
	fxCompose = `package compose

import (
	"context"

	"` + mod + `/internal/platform/rbac"
)

func run(ctx context.Context) error { return rbac.Seed(ctx, nil) }
`
	seedRow = `{"package":"internal/platform/rbac","function":"Seed","tables":["authz_roles"],"disposition":"system","category":"sync","ticket":"T-1","reason":"r","callers":["internal/compose.run"]}`
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(rel)), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fxClass(t string) (owners.Class, bool) {
	switch t {
	case "authz_roles", "authn_accounts":
		return owners.Config, true
	case "notes":
		return owners.System, true
	}
	return "", false
}

func fxFiles(extra map[string]string) map[string]string {
	f := map[string]string{
		"internal/platform/store/store.go":      fxStore,
		"internal/platform/operation/step/s.go": fxStep,
		"internal/platform/rbac/rbac.go":        fxRBAC,
		"internal/compose/c.go":                 fxCompose,
	}
	for k, v := range extra {
		if v == "" {
			delete(f, k)
		} else {
			f[k] = v
		}
	}
	return f
}

func fxWriters(rows ...string) string {
	return `{"about":"x","adr":"` + DefaultADR + `","categories":{"sync":"s","bootstrap":"b","attestation":"a"},"widening_categories":["bootstrap","attestation"],"writers":[` + strings.Join(rows, ",") + `]}`
}

func fxADR(block string) string {
	return "---\nstatus: ratified\n---\n# ADR\n\n```o3-widening\n" + block + "```\n"
}

const fxBlock = "bootstrap -\nattestation -\n"

func o3run(t *testing.T, files map[string]string, writers, block string, mig map[string]string) ([]Violation, O3Report) {
	t.Helper()
	all := map[string]string{O3WritersFile: writers}
	for k, v := range files {
		all[k] = v
	}
	for k, v := range mig {
		all["migrations/"+k] = v
	}
	root := tree(t, fixtureDAG, all)
	writeFile(t, root, DefaultADR, fxADR(block))
	vs, rep, err := checkO3(root, DefaultADR, o3Opts{ClassOf: fxClass, Targets: []scan.Target{{GOOS: "linux", GOARCH: "amd64"}}})
	if err != nil {
		t.Fatal(err)
	}
	return vs, rep
}

func msgs(vs []Violation) string {
	var out []string
	for _, v := range vs {
		out = append(out, v.Pos+": "+v.Msg)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func wantO3(t *testing.T, vs []Violation, sub ...string) {
	t.Helper()
	if len(vs) != len(sub) {
		t.Fatalf("want %d violation(s) %q, got %d:\n%s", len(sub), sub, len(vs), msgs(vs))
	}
	for _, s := range sub {
		if !strings.Contains(msgs(vs), s) {
			t.Fatalf("no violation contains %q:\n%s", s, msgs(vs))
		}
	}
	for _, v := range vs {
		if v.Check != "O3" || !strings.Contains(v.String(), "[rule 10]") {
			t.Fatalf("violation %v is not an O3 rule 10 violation", v)
		}
	}
}

// Seed also has a note-table write and a read, neither of which is a configuration write.
func TestO3Clean(t *testing.T) {
	vs, rep := o3run(t, fxFiles(nil), fxWriters(seedRow), fxBlock, nil)
	if len(vs) != 0 {
		t.Fatalf("violations:\n%s", msgs(vs))
	}
	// Create/ins write authz_roles (guarded by the Step), Seed writes it (system row).
	if rep.Sites != 2 || rep.Roots != 2 || rep.Guarded != 2 || rep.System != 1 || len(rep.Pending) != 0 {
		t.Fatalf("report = %+v", rep)
	}
}

func TestO3UnguardedRoots(t *testing.T) {
	cases := map[string]struct {
		extra map[string]string
		want  string
	}{
		"exported store.Tx writer": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/store")
func Raw(ctx context.Context, tx store.Tx) error { return tx.Exec(ctx, "UPDATE authz_roles SET id = 'y'") }
`}, "rbac.Raw writes configuration table authz_roles with no guard"},
		"a step param but its own transaction": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/operation/step"; "` + mod + `/internal/platform/store")
func Own(ctx context.Context, s step.Step, db *store.DB) error {
	return db.InTx(ctx, func(tx store.Tx) error { return tx.Exec(ctx, "DELETE FROM authz_roles") })
}
`}, "rbac.Own writes configuration table authz_roles"},
		"a step param and a store.Tx param": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/operation/step"; "` + mod + `/internal/platform/store")
func Both(ctx context.Context, s step.Step, tx store.Tx) error { return tx.Exec(ctx, "DELETE FROM authz_roles") }
`}, "rbac.Both writes configuration table authz_roles"},
		"local assigned from elsewhere": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/operation/step"; "` + mod + `/internal/platform/store")
func Swap(ctx context.Context, s step.Step, other func() store.Tx) error {
	tx := s.Tx()
	tx = other()
	return tx.Exec(ctx, "DELETE FROM authz_roles")
}
`}, "rbac.Swap writes configuration table authz_roles"},
		"step.Tx handed to nothing, a different tx handed on": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/operation/step"; "` + mod + `/internal/platform/store")
func Hand(ctx context.Context, s step.Step, other store.Tx) error { return ins(ctx, other) }
`}, "rbac.Hand writes configuration table authz_roles"},
		"helper reached from an unguarded caller": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/store")
func Sneaky(ctx context.Context, tx store.Tx) error { return ins(ctx, tx) }
`}, "rbac.Sneaky writes configuration table authz_roles"},
		"helper taken as a value": {map[string]string{"internal/platform/rbac/x.go": `package rbac
var Hook = ins
`}, "rbac.ins writes configuration table authz_roles"},
		"uncalled helper": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/store")
func dead(ctx context.Context, tx store.Tx) error { return tx.Exec(ctx, "INSERT INTO authn_accounts (id) VALUES (1)") }
`}, "rbac.dead writes configuration table authn_accounts"},
		"helper cycle with no guarded member": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/store")
func a(ctx context.Context, tx store.Tx, n int) error { tx.Exec(ctx, "INSERT INTO authn_accounts (id) VALUES (1)"); return b(ctx, tx, n) }
func b(ctx context.Context, tx store.Tx, n int) error { return a(ctx, tx, n) }
`}, "writes configuration table authn_accounts"},
		"package-level initialiser": {map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/store")
var w = func(ctx context.Context, tx store.Tx) error { return tx.Exec(ctx, "TRUNCATE authz_roles, notes") }
`}, "writes configuration table authz_roles"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			vs, _ := o3run(t, fxFiles(c.extra), fxWriters(seedRow), fxBlock, nil)
			if len(vs) == 0 || !strings.Contains(msgs(vs), c.want) {
				t.Fatalf("want a violation containing %q, got:\n%s", c.want, msgs(vs))
			}
		})
	}
}

func TestO3UnfoldableSQL(t *testing.T) {
	vs, _ := o3run(t, fxFiles(map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "fmt"; "` + mod + `/internal/platform/store")
func Dyn(ctx context.Context, tx store.Tx, t string) error { return tx.Exec(ctx, fmt.Sprintf("DELETE FROM %s", t)) }
`}), fxWriters(seedRow), fxBlock, nil)
	wantO3(t, vs, "internal/platform/rbac/x.go:3: the SQL argument of Exec is not a constant O3 can fold")
}

func TestO3TestFilesAreNotJudged(t *testing.T) {
	vs, _ := o3run(t, fxFiles(map[string]string{"internal/platform/rbac/x_test.go": `package rbac
import ("context"; "` + mod + `/internal/platform/store")
func raw(ctx context.Context, tx store.Tx) error { return tx.Exec(ctx, "DELETE FROM authz_roles") }
`}), fxWriters(seedRow), fxBlock, nil)
	if len(vs) != 0 {
		t.Fatalf("violations:\n%s", msgs(vs))
	}
}

func TestO3SystemRowCallers(t *testing.T) {
	// A new caller that is not listed.
	vs, _ := o3run(t, fxFiles(map[string]string{"internal/compose/d.go": `package compose
import ("context"; "` + mod + `/internal/platform/rbac")
func other(ctx context.Context) error { return rbac.Seed(ctx, nil) }
var asValue = rbac.Seed
`}), fxWriters(seedRow), fxBlock, nil)
	wantO3(t, vs, "internal/compose/d.go:3: internal/compose.other references system writer", "internal/compose/d.go:4: a package-level initialiser in internal/compose references system writer")
	// A listed caller that no longer calls it.
	stale := strings.Replace(seedRow, `["internal/compose.run"]`, `["internal/compose.run","internal/compose.gone"]`, 1)
	vs, _ = o3run(t, fxFiles(nil), fxWriters(stale), fxBlock, nil)
	wantO3(t, vs, "stale caller: internal/compose.gone no longer references")
	// "*" lifts the restriction.
	star := strings.Replace(seedRow, `["internal/compose.run"]`, `["*"]`, 1)
	vs, _ = o3run(t, fxFiles(map[string]string{"internal/compose/d.go": `package compose
import ("context"; "` + mod + `/internal/platform/rbac")
func other(ctx context.Context) error { return rbac.Seed(ctx, nil) }
`}), fxWriters(star), fxBlock, nil)
	wantO3(t, vs)
}

func TestO3ExportedCallerInOwningPackageNeedsARow(t *testing.T) {
	files := fxFiles(map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/store")
func Reexport(ctx context.Context, tx store.Tx) error { return Seed(ctx, tx) }
`})
	row := strings.Replace(seedRow, `["internal/compose.run"]`, `["internal/compose.run","internal/platform/rbac.Reexport"]`, 1)
	vs, _ := o3run(t, files, fxWriters(row), fxBlock, nil)
	wantO3(t, vs, "internal/platform/rbac/x.go:3: internal/platform/rbac.Reexport writes configuration table authz_roles with no guard")
	// With its own row it passes (as a convert row, until its ticket converts it).
	conv := `{"package":"internal/platform/rbac","function":"Reexport","tables":["authz_roles"],"disposition":"convert","ticket":"T-2","reason":"r"}`
	vs, rep := o3run(t, files, fxWriters(row, conv), fxBlock, nil)
	wantO3(t, vs)
	if len(rep.Pending) != 1 || !strings.Contains(rep.Pending[0], "Reexport [authz_roles] (T-2)") {
		t.Fatalf("pending = %v", rep.Pending)
	}
}

func TestO3StaleRows(t *testing.T) {
	// A system row whose function no longer writes the table.
	noSeed := strings.Replace(seedRow, `"function":"Seed"`, `"function":"Read"`, 1)
	vs, _ := o3run(t, fxFiles(nil), fxWriters(seedRow, noSeed), fxBlock, nil)
	wantO3(t, vs, "stale system row: internal/platform/rbac.Read is not the root of any write", "stale caller: internal/compose.run no longer references internal/platform/rbac.Read")
	// A convert row for a function that is now guarded, and one for a function that is gone.
	guarded := `{"package":"internal/platform/rbac","function":"Create","tables":["authz_roles"],"disposition":"convert","ticket":"T-3","reason":"r"}`
	gone := `{"package":"internal/platform/rbac","function":"Vanished","tables":["authz_roles"],"disposition":"convert","ticket":"T-3","reason":"r"}`
	vs, _ = o3run(t, fxFiles(nil), fxWriters(seedRow, guarded, gone), fxBlock, nil)
	wantO3(t, vs, "stale convert row: internal/platform/rbac.Create is now guarded", "stale convert row: internal/platform/rbac.Vanished no longer writes")
}

func TestO3ConvertRows(t *testing.T) {
	files := fxFiles(map[string]string{"internal/platform/rbac/x.go": `package rbac
import ("context"; "` + mod + `/internal/platform/store")
func Raw(ctx context.Context, tx store.Tx) error { return tx.Exec(ctx, "UPDATE authz_roles SET id = 'y'") }
`})
	conv := `{"package":"internal/platform/rbac","function":"Raw","tables":["authz_roles"],"disposition":"convert","ticket":"T-9","reason":"r"}`
	vs, rep := o3run(t, files, fxWriters(seedRow, conv), fxBlock, nil)
	wantO3(t, vs)
	if len(rep.Pending) != 1 || rep.Guarded != 2 || rep.Roots != 3 {
		t.Fatalf("report = %+v", rep)
	}
	// The row names the table: a second table written by the same root is a violation.
	files["internal/platform/rbac/x.go"] = strings.Replace(files["internal/platform/rbac/x.go"], "UPDATE authz_roles SET id = 'y'", "UPDATE authz_roles SET id = 'y'; UPDATE authn_accounts SET id = 1", 1)
	vs, _ = o3run(t, files, fxWriters(seedRow, conv), fxBlock, nil)
	wantO3(t, vs, "rbac.Raw writes configuration table authn_accounts with no guard")
}

func TestO3MalformedRows(t *testing.T) {
	mut := func(from, to string) string { return strings.Replace(seedRow, from, to, 1) }
	cases := map[string]struct {
		rows []string
		want string
	}{
		"unknown category": {[]string{mut(`"sync"`, `"nope"`)}, `unknown category "nope"`},
		"no reason":        {[]string{mut(`"reason":"r"`, `"reason":" "`)}, "no reason"},
		"no callers":       {[]string{mut(`,"callers":["internal/compose.run"]`, ``)}, "no callers"},
		"no ticket":        {[]string{mut(`"T-1"`, `""`)}, `ticket "" is not T-<n>`},
		"system table":     {[]string{mut(`"authz_roles"`, `"notes"`)}, "table notes is not a configuration"},
		"unknown table":    {[]string{mut(`"authz_roles"`, `"nope"`)}, "table nope is not a configuration"},
		"bad disposition":  {[]string{mut(`"system"`, `"maybe"`)}, `disposition "maybe"`},
		"duplicate":        {[]string{seedRow, seedRow}, "duplicate row"},
		"star with others": {[]string{mut(`["internal/compose.run"]`, `["*","internal/compose.run"]`)}, `"*" must stand alone`},
		"star in widening": {[]string{mut(`"sync"`, `"bootstrap"`)[:0] + strings.Replace(mut(`"sync"`, `"bootstrap"`), `["internal/compose.run"]`, `["*"]`, 1)}, `never allowed in a widening category`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			block := fxBlock
			if name == "star in widening" {
				block = "bootstrap internal/platform/rbac.Seed <- *\nattestation -\n"
			}
			vs, _ := o3run(t, fxFiles(nil), fxWriters(c.rows...), block, nil)
			if !strings.Contains(msgs(vs), c.want) {
				t.Fatalf("want a violation containing %q, got:\n%s", c.want, msgs(vs))
			}
		})
	}
}

func TestO3WideningBlock(t *testing.T) {
	boot := strings.Replace(seedRow, `"sync"`, `"bootstrap"`, 1)
	good := "bootstrap internal/platform/rbac.Seed <- internal/compose.run\nattestation -\n"
	vs, _ := o3run(t, fxFiles(nil), fxWriters(boot), good, nil)
	wantO3(t, vs)

	cases := map[string]struct{ block, want string }{
		"extra caller in the block":  {"bootstrap internal/platform/rbac.Seed <- internal/compose.run, internal/compose.other\nattestation -\n", "callers in " + O3WritersFile},
		"block row the file lacks":   {good + "attestation internal/platform/rbac.Gone <- internal/compose.run\n", "has no such system row"},
		"file row the block lacks":   {"bootstrap -\nattestation -\n", "is not in the ADR's o3-widening block"},
		"category the file lacks":    {good + "enduser-enrolment -\n", "lacks"},
		"category only in the file":  {"bootstrap internal/platform/rbac.Seed <- internal/compose.run\n", "which the ADR's o3-widening block lacks"},
		"row under another category": {"attestation internal/platform/rbac.Seed <- internal/compose.run\nbootstrap -\n", "has no such system row"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			vs, _ := o3run(t, fxFiles(nil), fxWriters(boot), c.block, nil)
			if !strings.Contains(msgs(vs), c.want) {
				t.Fatalf("want a violation containing %q, got:\n%s", c.want, msgs(vs))
			}
		})
	}
	// A new caller in the code and in the file's row, but not in the block: the ADR must change first.
	files := fxFiles(map[string]string{"internal/compose/d.go": `package compose
import ("context"; "` + mod + `/internal/platform/rbac")
func other(ctx context.Context) error { return rbac.Seed(ctx, nil) }
`})
	wider := strings.Replace(boot, `["internal/compose.run"]`, `["internal/compose.run","internal/compose.other"]`, 1)
	vs, _ = o3run(t, files, fxWriters(wider), good, nil)
	wantO3(t, vs, "widening row internal/platform/rbac.Seed: callers in")
	// A category with no row is not a failure.
	vs, _ = o3run(t, fxFiles(nil), fxWriters(seedRow), fxBlock, nil)
	wantO3(t, vs)
}

func TestO3AdrBlockErrors(t *testing.T) {
	root := tree(t, fixtureDAG, map[string]string{O3WritersFile: fxWriters(), "go.mod": "module " + mod + "\n\ngo 1.27.0\n"})
	for name, adr := range map[string]string{
		"no block":   "# ADR\n",
		"two":        fxADR(fxBlock) + fxADR(fxBlock),
		"unclosed":   "```o3-widening\nbootstrap -\n",
		"no arrow":   fxADR("bootstrap a.B\n"),
		"no callers": fxADR("bootstrap a.B <- \n"),
	} {
		writeFile(t, root, DefaultADR, adr)
		if _, _, err := checkO3(root, DefaultADR, o3Opts{ClassOf: fxClass, Targets: []scan.Target{{GOOS: "linux", GOARCH: "amd64"}}}); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestO3Migrations(t *testing.T) {
	fn := "CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$\nBEGIN\n  UPDATE authz_roles SET id = 'x';\n  RETURN NEW;\nEND $$;\n"
	vs, _ := o3run(t, fxFiles(nil), fxWriters(seedRow), fxBlock, map[string]string{"0001_a_b.sql": "-- ok\nCREATE TABLE public.authz_roles (id int);\n" + fn})
	wantO3(t, vs, "migrations/0001_a_b.sql:3: a function, DO or trigger body writes configuration table authz_roles")
	do := "DO $body$ BEGIN INSERT INTO authn_accounts (id) VALUES (1); END $body$;\n"
	vs, _ = o3run(t, fxFiles(nil), fxWriters(seedRow), fxBlock, map[string]string{"0002_a_b.sql": do})
	wantO3(t, vs, "migrations/0002_a_b.sql:1: a function, DO or trigger body writes configuration table authn_accounts")
	// Top-level backfill, comments, string literals and writes to system tables are fine.
	ok := "-- UPDATE authz_roles\nUPDATE authz_roles SET id = 1;\nINSERT INTO notes (id) VALUES (1);\nCREATE FUNCTION g() RETURNS int LANGUAGE sql AS $$ SELECT 'delete from authz_roles'::int $$;\n"
	vs, _ = o3run(t, fxFiles(nil), fxWriters(seedRow), fxBlock, map[string]string{"0003_a_b.sql": ok})
	wantO3(t, vs)
	// A single-quoted body is unreadable, so it fails closed.
	vs, _ = o3run(t, fxFiles(nil), fxWriters(seedRow), fxBlock, map[string]string{"0004_a_b.sql": "CREATE FUNCTION h() RETURNS int AS 'UPDATE authz_roles SET id = 1' LANGUAGE sql;\n"})
	wantO3(t, vs, "single-quoted")
	// A table with no write class.
	vs, _ = o3run(t, fxFiles(nil), fxWriters(seedRow), fxBlock, map[string]string{"0005_a_b.sql": "CREATE TABLE public.mystery (id int);\n"})
	wantO3(t, vs, "table mystery has no write class")
}

func TestSQLWrites(t *testing.T) {
	cases := map[string][]string{
		"INSERT INTO authz_roles (a) VALUES (1)":                                             {"authz_roles"},
		"insert into public.authz_roles(a) values (1)":                                       {"authz_roles"},
		`INSERT INTO "authz_roles" (a) VALUES (1)`:                                           {"authz_roles"},
		"UPDATE authz_roles SET a = 1":                                                       {"authz_roles"},
		"UPDATE ONLY authz_roles SET a = 1":                                                  {"authz_roles"},
		"DELETE FROM authz_roles WHERE a = 1":                                                {"authz_roles"},
		"MERGE INTO authz_roles t USING x ON true WHEN MATCHED THEN DELETE":                  {"authz_roles"},
		"COPY authz_roles (a) FROM STDIN":                                                    {"authz_roles"},
		"TRUNCATE authz_roles":                                                               {"authz_roles"},
		"TRUNCATE TABLE ONLY public.authz_roles, notes RESTART IDENTITY":                     {"authn_accounts"[:0] + "authz_roles", "notes"},
		"WITH x AS (DELETE FROM authz_roles RETURNING id) INSERT INTO notes SELECT * FROM x": {"authz_roles", "notes"},
		"INSERT INTO notes (a) VALUES (1) ON CONFLICT (a) DO UPDATE SET a = 2":               {"notes"},
		"SELECT * FROM authz_roles FOR UPDATE":                                               nil,
		"SELECT * FROM authz_roles FOR UPDATE OF authz_roles SKIP LOCKED":                    nil,
		"SELECT 'delete from authz_roles' -- update authz_roles":                             nil,
		"/* insert into authz_roles */ SELECT 1":                                             nil,
		"COPY (SELECT 1) TO STDOUT":                                                          nil,
	}
	for sql, want := range cases {
		var got []string
		for t := range sqlWrites(sql) {
			got = append(got, t)
		}
		sort.Strings(got)
		sort.Strings(want)
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q: tables = %v, want %v", sql, got, want)
		}
	}
}

func TestSplitFn(t *testing.T) {
	for in, want := range map[string][2]string{
		"internal/compose/server.firstOwners.CreateFirstOwner": {"internal/compose/server", "firstOwners.CreateFirstOwner"},
		"internal/platform/authn.CreateIn":                     {"internal/platform/authn", "CreateIn"},
	} {
		p, f := splitFn(in)
		if p != want[0] || f != want[1] {
			t.Errorf("%s -> %s %s", in, p, f)
		}
	}
}

func TestO3AllowListIsValidJSON(t *testing.T) {
	var f o3File
	if err := json.Unmarshal([]byte(fxWriters(seedRow)), &f); err != nil {
		t.Fatal(err)
	}
}

// The repository itself: every config write has a guard or a pending convert row.
func TestO3OnTheRepository(t *testing.T) {
	vs, rep, err := CheckO3("../../..", DefaultADR)
	if err != nil {
		t.Fatal(err)
	}
	if len(vs) != 0 {
		t.Fatalf("violations:\n%s", msgs(vs))
	}
	if rep.Sites == 0 || rep.System == 0 {
		t.Fatalf("O3 found nothing to check: %+v", rep)
	}
}
