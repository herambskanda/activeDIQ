package inventory_test

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/migrations"
)

// T-2295 (ADR-0018): inventory_ancestors holds one edge per element of directory_objects.ancestry, kept by
// statement-level triggers, for every writer.

const ancMig = "0094_inventory_ancestors.sql"

// ancDiff counts the edges the arrays give that the table lacks, and the edges the table has that the arrays do not give.
func (e *env) ancDiff(t *testing.T, tid tenant.ID) (missing, extra, want int) {
	t.Helper()
	const exp = `SELECT d.tenant_id, d.connection_id, a.g, d.object_guid FROM public.directory_objects d CROSS JOIN LATERAL unnest(d.ancestry) AS a(g)`
	const act = `SELECT tenant_id, connection_id, ancestor_guid, object_guid FROM public.inventory_ancestors`
	out := e.ownerRun(t, tid, `SELECT (SELECT count(*) FROM (`+exp+` EXCEPT `+act+`) d)::text || ' ' || (SELECT count(*) FROM (`+act+` EXCEPT `+exp+`) d)::text || ' ' || (SELECT count(*) FROM (`+exp+`) d)::text`)
	fmt.Sscan(out[0], &missing, &extra, &want)
	return
}

func (e *env) wantAncestors(t *testing.T, when string) {
	t.Helper()
	for name, tid := range map[string]tenant.ID{"A": e.a, "B": e.b} {
		if m, x, _ := e.ancDiff(t, tid); m != 0 || x != 0 {
			t.Fatalf("%s: tenant %s edges differ from unnest(ancestry): %d missing, %d extra", when, name, m, x)
		}
	}
}

func ancGUID(prefix, i int) string { return fmt.Sprintf("%08x-0000-4000-8000-%012x", prefix, i) }

// AN1: random inserts, deletes, moves (ancestry rewrites of a subtree), tombstones, attribute-only
// updates and truncated chains, in two tenants: the edge set equals unnest(ancestry) after every step, and one
// tenant's writes never change the other's edges.
func Test_AN1_edges_equal_the_ancestry_arrays_under_random_writes(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		seed := int64(2295)
		rng := rand.New(rand.NewSource(seed))
		type tn struct {
			id    tenant.ID
			conns []string
			n     int
		}
		ts := []*tn{{id: e.a, conns: []string{string(e.adA), string(e.enA)}}, {id: e.b, conns: []string{string(e.adB)}}}
		insert := func(x *tn, anc string) {
			x.n++
			conn := x.conns[rng.Intn(len(x.conns))]
			e.ownerRun(t, x.id, `INSERT INTO public.directory_objects (tenant_id, connection_id, object_guid, kind, object_class, ancestry, observed_at)
				SELECT $1::uuid, $2::uuid, $3::uuid, 'ou', 'organizationalUnit', `+anc+`, now()`, x.id.String(), conn, ancGUID(0xa0+len(x.conns), x.n))
		}
		for step := 0; step < 120; step++ {
			x := ts[rng.Intn(len(ts))]
			other := ts[1-indexOf(ts, x)]
			beforeOther := e.ancSnapshot(t, other.id)
			// a random existing ancestor chain: up to 6 random GUIDs of this tenant's objects
			chain := `ARRAY(SELECT object_guid FROM (SELECT object_guid FROM public.directory_objects ORDER BY random() LIMIT ` + fmt.Sprint(rng.Intn(7)) + `) c)`
			op := rng.Intn(10)
			switch {
			case op < 4:
				insert(x, chain)
			case op == 4: // delete a few rows (a bulk statement)
				e.ownerRun(t, x.id, `DELETE FROM public.directory_objects WHERE object_guid IN (SELECT object_guid FROM public.directory_objects ORDER BY random() LIMIT 3)`)
			case op == 5: // move: rewrite the ancestry of a random subtree in one statement, as rewriteDescendants does
				e.ownerRun(t, x.id, `UPDATE public.directory_objects SET ancestry = `+chain+` WHERE object_guid IN (SELECT object_guid FROM public.directory_objects ORDER BY random() LIMIT 4)`)
			case op == 6: // identity never changes (AD403): a connection change is refused, so no edge can follow it
				if n, err := e.tryOwner(x.id, `UPDATE public.directory_objects SET connection_id = $1::uuid WHERE connection_id <> $1::uuid`, x.conns[len(x.conns)-1]); err == nil && n > 0 {
					t.Fatalf("a connection_id change of %d rows was accepted", n)
				}
			case op == 7: // tombstone and attribute-only update: no ancestry change, no edge change
				e.ownerRun(t, x.id, `UPDATE public.directory_objects SET state = 'deleted', display_name = 'x' WHERE object_guid IN (SELECT object_guid FROM public.directory_objects ORDER BY random() LIMIT 3)`)
			case op == 8: // a chain stored as unknown ('{}')
				e.ownerRun(t, x.id, `UPDATE public.directory_objects SET ancestry = '{}', ancestry_complete = false WHERE object_guid IN (SELECT object_guid FROM public.directory_objects ORDER BY random() LIMIT 2)`)
			default: // the longest chain the CHECK admits, with a repeated element
				insert(x, `ARRAY(SELECT gen_random_uuid() FROM generate_series(1, 127)) || ARRAY(SELECT gen_random_uuid() LIMIT 1)`)
			}
			if m, d, _ := e.ancDiff(t, x.id); m != 0 || d != 0 {
				t.Fatalf("seed %d step %d op %d: %d edges missing, %d extra", seed, step, op, m, d)
			}
			if after := e.ancSnapshot(t, other.id); after != beforeOther {
				t.Fatalf("seed %d step %d: tenant %s's write changed the other tenant's edges", seed, step, x.id)
			}
		}
		e.wantAncestors(t, "after the run")
		// A bulk statement with repeated ancestors in one chain is accepted (set semantics).
		e.ownerRun(t, e.a, `INSERT INTO public.directory_objects (tenant_id, connection_id, object_guid, kind, object_class, ancestry, observed_at)
			SELECT $1::uuid, $2::uuid, gen_random_uuid(), 'ou', 'organizationalUnit', ARRAY[$3::uuid, $3::uuid], now() FROM generate_series(1, 5)`, e.a.String(), string(e.adA), ancGUID(1, 1))
		e.wantAncestors(t, "repeated ancestor")
		// Rebuild repairs a forged table and a lost one.
		e.ownerRun(t, e.a, `DELETE FROM public.inventory_ancestors`)
		if m, _, _ := e.ancDiff(t, e.a); m == 0 {
			t.Fatal("the fixture is too small: no edges to lose")
		}
		e.ownerRun(t, e.a, `SELECT public.inventory_ancestors_rebuild()::text`)
		e.wantAncestors(t, "after the rebuild")
	})
}

func indexOf[T comparable](xs []T, x T) int {
	for i, y := range xs {
		if y == x {
			return i
		}
	}
	return -1
}

func (e *env) ancSnapshot(t *testing.T, tid tenant.ID) string {
	t.Helper()
	return e.ownerRun(t, tid, `SELECT coalesce(md5(string_agg(connection_id::text || ancestor_guid::text || object_guid::text, ',' ORDER BY connection_id, ancestor_guid, object_guid)), '') FROM public.inventory_ancestors`)[0]
}

// The migration over a populated database: the backfill equals the arrays for both tenants, FORCE is back on, and the
// structure and privileges are as ADR-0018 and the security review (T-2294) say.
func Test_migration_0094_backfills_and_is_shaped_as_the_ADR_says(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setupFS(t, s, migrationsFS(t, func(n string) bool { return n < ancMig }))
		for _, x := range []struct {
			tid  tenant.ID
			conn string
		}{{e.a, string(e.adA)}, {e.b, string(e.adB)}} {
			e.ownerRun(t, x.tid, `INSERT INTO public.directory_objects (tenant_id, connection_id, object_guid, kind, object_class, ancestry, observed_at)
				SELECT $1::uuid, $2::uuid, gen_random_uuid(), 'user', 'user', ARRAY(SELECT gen_random_uuid() FROM generate_series(1, 1 + g % 5)), now() FROM generate_series(1, 40) g`, x.tid.String(), x.conn)
		}
		if err := e.d.Apply(context.Background(), migrationsFS(t, func(n string) bool { return n == ancMig })); err != nil {
			t.Fatal(err)
		}
		for name, tid := range map[string]tenant.ID{"A": e.a, "B": e.b} {
			m, x, w := e.ancDiff(t, tid)
			if w == 0 || m != 0 || x != 0 {
				t.Errorf("tenant %s: %d missing, %d extra of %d expected (non-zero and equal)", name, m, x, w)
			}
			if got := e.ownerRun(t, tid, `SELECT count(*)::text FROM public.inventory_ancestors WHERE tenant_id <> $1::uuid`, tid.String()); got[0] != "0" {
				t.Errorf("tenant %s sees %s edges of another tenant", name, got[0])
			}
		}
		one := func(sql string) string {
			r := e.strings(t, sql)
			if len(r) != 1 {
				t.Fatalf("%s -> %v", sql, r)
			}
			return r[0]
		}
		for _, tbl := range []string{"inventory_ancestors", "directory_objects"} {
			if v := one(`SELECT relrowsecurity::text || relforcerowsecurity::text FROM pg_class WHERE oid = 'public.` + tbl + `'::regclass`); v != "truetrue" {
				t.Errorf("%s RLS enable/force: %s", tbl, v)
			}
		}
		if v := one(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid = 'public.inventory_ancestors'::regclass AND contype = 'p'`); v != "PRIMARY KEY (tenant_id, connection_id, ancestor_guid, object_guid)" {
			t.Errorf("primary key: %q", v)
		}
		if v := one(`SELECT string_agg(pg_get_expr(polqual, polrelid) || ' / ' || pg_get_expr(polwithcheck, polrelid), '|') FROM pg_policy WHERE polrelid = 'public.inventory_ancestors'::regclass`); !strings.Contains(v, "app.tenant_id") || !strings.Contains(v, "/ (tenant_id") {
			t.Errorf("policy: %q", v)
		}
		for _, p := range []struct {
			priv string
			want bool
		}{{"SELECT", true}, {"INSERT", true}, {"DELETE", true}, {"UPDATE", false}, {"TRUNCATE", false}} {
			if v := one(fmt.Sprintf(`SELECT has_table_privilege(current_user, 'public.inventory_ancestors', '%s')::text`, p.priv)); v != fmt.Sprint(p.want) {
				t.Errorf("runtime role %s: %s, want %v", p.priv, v, p.want)
			}
		}
		for _, fn := range []string{"inventory_ancestors_sync()", "inventory_ancestors_rebuild()"} {
			if v := one(`SELECT has_function_privilege(current_user, 'public.` + fn + `', 'EXECUTE')::text`); v != "false" {
				t.Errorf("runtime role may EXECUTE %s", fn)
			}
		}
		if v := one(`SELECT prosecdef::text || ' ' || coalesce(array_to_string(proconfig, ','), '') FROM pg_proc WHERE oid = 'public.inventory_ancestors_sync()'::regprocedure`); v != "false search_path=pg_catalog, public" {
			t.Errorf("function security / config: %q", v)
		}
		if v := one(`SELECT prosrc FROM pg_proc WHERE oid = 'public.inventory_ancestors_sync()'::regprocedure`); strings.Contains(v, "current_setting") {
			t.Error("the trigger function reads current_setting: the tenant must come from the source row")
		}
		trg := e.strings(t, `SELECT (tgtype & 1)::text || ':' || (tgtype & 2)::text || ':' || (tgtype & 28)::text || ':' || (tgattr::text = '')::text || ':' || (tgoldtable IS NOT NULL)::text || ':' || (tgnewtable IS NOT NULL)::text
			FROM pg_trigger WHERE tgrelid = 'public.directory_objects'::regclass AND tgfoid = 'public.inventory_ancestors_sync()'::regprocedure ORDER BY tgtype`)
		if strings.Join(trg, " ") != "0:0:4:true:false:true 0:0:8:true:true:false 0:0:16:true:true:true" {
			t.Errorf("triggers: %v", trg)
		}
		src, _ := migrations.FS.ReadFile(ancMig)
		if !strings.Contains(string(src), "-- write-class: inventory_ancestors system") {
			t.Error("the migration lacks the write-class annotation")
		}
		vacuumed := false
		for _, stmt := range migrations.After(string(src)) {
			vacuumed = vacuumed || strings.HasPrefix(stmt, "VACUUM (ANALYZE) public.inventory_ancestors")
		}
		if !vacuumed {
			t.Error("the migration has no -- after: VACUUM (ANALYZE) of the edges")
		}
		if v := one(`SELECT (reltuples > 0)::text FROM pg_class WHERE oid = 'public.inventory_ancestors'::regclass`); v != "true" {
			t.Errorf("the edges have not been analysed: %s", v)
		}
	})
}

// AN1, static half (ADR-0018 rule 1): nothing outside the migration writes inventory_ancestors.
var ancWrite = regexp.MustCompile(`(?is)(insert\s+into|delete\s+from|update|truncate(\s+table)?|copy)\s+(only\s+)?(public\.)?inventory_ancestors\b`)

func Test_AN1_nothing_outside_the_migration_writes_the_edge_table(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	for _, dir := range []string{"internal", "cmd", "tools", "migrations"} {
		_ = filepath.Walk(filepath.Join(root, dir), func(p string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !(strings.HasSuffix(p, ".go") || strings.HasSuffix(p, ".sql")) {
				return nil
			}
			// the migration itself, and this file (which holds the patterns and the fixtures' repair checks)
			if filepath.Base(p) == ancMig || filepath.Base(p) == "ancestors_test.go" {
				return nil
			}
			b, err := os.ReadFile(p)
			if err == nil && ancWrite.Match(b) {
				t.Errorf("%s writes inventory_ancestors: only the triggers of %s may", p, ancMig)
			}
			return nil
		})
	}
}

// tryOwner runs one statement as the owner with the tenant set and returns its error instead of failing the test.
func (e *env) tryOwner(tid tenant.ID, sql string, args ...any) (int64, error) {
	ctx := context.Background()
	c, err := e.d.OwnerForTenant(ctx, tid.String())
	if err != nil {
		return 0, err
	}
	defer c.Close(ctx)
	tag, err := c.Exec(ctx, sql, args...)
	return tag.RowsAffected(), err
}
