package storetest

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The catalog of a database as text lines that name things instead of using OIDs, so that two databases of one
// server compare line by line. Each query returns one text column.
var catalogQueries = []struct{ name, sql string }{
	// The pg_database entry itself: what CREATE DATABASE ... TEMPLATE does not copy.
	{"database", `SELECT (to_jsonb(d) - 'oid' - 'datname' - 'datacl' - 'datdba' - 'datfrozenxid' - 'datminmxid')::text || ' owner=' || pg_get_userbyid(d.datdba)
		|| ' default-acl=' || (d.datacl IS NULL)::text FROM pg_database d WHERE d.datname = current_database()`},
	{"database acl", `SELECT format('%s grants %s to %s grantable=%s', pg_get_userbyid(a.grantor), a.privilege_type,
		CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END, a.is_grantable)
		FROM pg_database d, aclexplode(coalesce(d.datacl, acldefault('d', d.datdba))) a WHERE d.datname = current_database()`},
	{"database effective privileges", `SELECT format('%s %s=%s', r, p, has_database_privilege(r, current_database(), p))
		FROM unnest(ARRAY['public', 'activediq_owner', 'activediq_app', 'activediq_catrust']) r, unnest(ARRAY['CONNECT', 'CREATE', 'TEMPORARY']) p`},
	{"database settings", `SELECT format('role=%s %s', CASE WHEN s.setrole = 0 THEN '*' ELSE pg_get_userbyid(s.setrole) END, s.setconfig)
		FROM pg_db_role_setting s JOIN pg_database d ON d.oid = s.setdatabase WHERE d.datname = current_database()`},
	{"database comment and labels", `SELECT 'comment ' || coalesce(shobj_description(d.oid, 'pg_database'), '-') || ' labels ' ||
		(SELECT count(*) FROM pg_shseclabel l WHERE l.objoid = d.oid)::text FROM pg_database d WHERE d.datname = current_database()`},
	{"database role dependencies", `SELECT format('%s %s', s.deptype, pg_get_userbyid(s.refobjid)) FROM pg_shdepend s JOIN pg_database d ON d.oid = s.objid
		WHERE s.classid = 'pg_database'::regclass AND s.refclassid = 'pg_authid'::regclass AND d.datname = current_database()`},
	// Inside the database.
	{"object role dependencies", `SELECT format('%s %s %s', s.deptype, pg_get_userbyid(s.refobjid),
		regexp_replace(pg_describe_object(s.classid, s.objid, s.objsubid), 'pg_toast_[0-9]+', 'pg_toast_N', 'g'))
		FROM pg_shdepend s JOIN pg_database d ON d.oid = s.dbid WHERE d.datname = current_database() AND s.refclassid = 'pg_authid'::regclass`},
	{"schemas", `SELECT format('%s owner=%s acl=%s', n.nspname, pg_get_userbyid(n.nspowner), (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(n.nspacl) a))
		FROM pg_namespace n WHERE n.nspname !~ '^pg_(toast_)?temp'`},
	{"relations", `SELECT format('%s.%s kind=%s owner=%s rls=%s force=%s persist=%s replident=%s options=%s acl=%s', n.nspname, c.relname, c.relkind,
		pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity, c.relpersistence, c.relreplident, c.reloptions,
		(SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(c.relacl) a))
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname !~ '^pg_(toast|temp)'`},
	{"columns", `SELECT format('%s.%s.%s #%s %s notnull=%s identity=%s generated=%s default=%s options=%s acl=%s', n.nspname, c.relname, a.attname, a.attnum,
		format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attidentity, a.attgenerated, pg_get_expr(d.adbin, d.adrelid), a.attoptions,
		(SELECT string_agg(x::text, ',' ORDER BY x::text) FROM unnest(a.attacl) x))
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid JOIN pg_namespace n ON n.oid = c.relnamespace
		LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
		WHERE a.attnum > 0 AND NOT a.attisdropped AND n.nspname !~ '^pg_(toast|temp)'`},
	// Every function, pg_catalog included: the installer's revokes are grants on pg_catalog functions.
	{"functions", `SELECT format('%s owner=%s secdef=%s volatile=%s config=%s source=%s acl=%s', p.oid::regprocedure, pg_get_userbyid(p.proowner), p.prosecdef,
		p.provolatile, p.proconfig, md5(p.prosrc), (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(p.proacl) a)) FROM pg_proc p`},
	{"types", `SELECT format('%s kind=%s owner=%s acl=%s', t.oid::regtype, t.typtype, pg_get_userbyid(t.typowner), (SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(t.typacl) a))
		FROM pg_type t JOIN pg_namespace n ON n.oid = t.typnamespace WHERE n.nspname !~ '^pg_(toast|temp)'`},
	{"languages", `SELECT format('%s owner=%s acl=%s', l.lanname, pg_get_userbyid(l.lanowner), l.lanacl) FROM pg_language l`},
	{"default privileges", `SELECT format('role=%s schema=%s type=%s acl=%s', pg_get_userbyid(d.defaclrole), coalesce(n.nspname, '*'), d.defaclobjtype,
		(SELECT string_agg(a::text, ',' ORDER BY a::text) FROM unnest(d.defaclacl) a))
		FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace`},
	{"constraints", `SELECT format('%s %s validated=%s %s', c.conrelid::regclass, c.conname, c.convalidated, pg_get_constraintdef(c.oid))
		FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname NOT IN ('pg_catalog', 'information_schema')`},
	{"indexes", `SELECT format('%s valid=%s ready=%s clustered=%s', pg_get_indexdef(i.indexrelid), i.indisvalid, i.indisready, i.indisclustered)
		FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname !~ '^pg_'`},
	{"triggers", `SELECT format('%s enabled=%s %s', t.tgrelid::regclass, t.tgenabled,
		CASE WHEN t.tgisinternal THEN 'internal ' || t.tgfoid::regproc::text || ' type=' || t.tgtype::text ELSE pg_get_triggerdef(t.oid) END) FROM pg_trigger t`},
	{"policies", `SELECT p::text FROM pg_policies p`},
	{"rules and views", `SELECT format('%s.%s %s', schemaname, viewname, definition) FROM pg_views WHERE schemaname NOT IN ('pg_catalog', 'information_schema')
		UNION ALL SELECT r::text FROM pg_rules r WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`},
	{"extensions", `SELECT format('%s %s schema=%s owner=%s', e.extname, e.extversion, e.extnamespace::regnamespace, pg_get_userbyid(e.extowner)) FROM pg_extension e`},
	{"event triggers, publications, large objects", `SELECT 'event trigger ' || evtname FROM pg_event_trigger UNION ALL SELECT 'publication ' || pubname FROM pg_publication
		UNION ALL SELECT 'large objects ' || count(*)::text FROM pg_largeobject_metadata`},
	{"sequences", `SELECT s::text FROM pg_sequences s`},
	{"planner statistics", `SELECT format('%s.%s %s null=%s distinct=%s', schemaname, tablename, attname, null_frac, n_distinct) FROM pg_stats WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`},
}

var volatileValue = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d(:?\d\d)?)?`)

// snapshot is every catalog line of d plus the rows of every table outside the system schemas, and the same
// database as pg_dump writes it with its database-level statements (--create).
func snapshot(t *testing.T, d *Database) (lines, dump []string) {
	t.Helper()
	ctx := context.Background()
	c, err := d.Admin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	collect := func(label, sql string) {
		rows, err := c.Query(ctx, sql)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		defer rows.Close()
		for rows.Next() {
			var s *string
			if err := rows.Scan(&s); err != nil {
				t.Fatalf("%s: %v", label, err)
			}
			if s != nil {
				lines = append(lines, label+": "+strings.ReplaceAll(*s, d.Name, "{db}"))
			}
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
	}
	for _, q := range catalogQueries {
		collect(q.name, q.sql)
	}
	tables, err := c.Query(ctx, `SELECT format('%I.%I', schemaname, tablename) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for tables.Next() {
		var n string
		if err := tables.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := tables.Err(); err != nil || len(names) == 0 {
		t.Fatalf("no tables listed: %v", err)
	}
	for _, n := range names {
		collect("rows of "+n, `SELECT row_to_json(r)::text FROM `+n+` r`)
	}
	for i := range lines {
		if strings.HasPrefix(lines[i], "rows of ") {
			lines[i] = volatileValue.ReplaceAllString(lines[i], "{value}")
		}
	}
	sort.Strings(lines)

	out, err := exec.Command("docker", "exec", d.s.id, "pg_dump", "-U", "postgres", "--create", d.Name).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("pg_dump: %v: %s", err, ee.Stderr)
		}
		t.Fatalf("pg_dump: %v", err)
	}
	for _, l := range strings.Split(strings.ReplaceAll(string(out), d.Name, "{db}"), "\n") {
		if !strings.HasPrefix(l, `\restrict `) && !strings.HasPrefix(l, `\unrestrict `) { // a random token per run
			dump = append(dump, volatileValue.ReplaceAllString(l, "{value}"))
		}
	}
	return lines, dump
}

// only returns the lines of a that b does not have, counting repeats.
func only(a, b []string) []string {
	have := map[string]int{}
	for _, l := range b {
		have[l]++
	}
	var out []string
	for _, l := range a {
		if have[l] > 0 {
			have[l]--
			continue
		}
		out = append(out, l)
	}
	return out
}

// The clone NewMigratedDatabase hands out must be the database NewDatabase plus Migrate makes: same owner,
// database privileges and settings, same objects, owners and grants, same rows, same pg_dump.
func TestClonedDatabaseEqualsMigrated(t *testing.T) {
	EachVersion(t, func(t *testing.T, s *Server) {
		migrated := s.NewDatabase(t)
		migrated.Migrate(t)
		cloned := s.NewMigratedDatabase(t)

		want, wantDump := snapshot(t, migrated)
		got, gotDump := snapshot(t, cloned)
		if len(want) < 1000 || len(wantDump) < 1000 {
			t.Fatalf("the snapshot is too small to prove anything: %d catalog lines, %d dump lines", len(want), len(wantDump))
		}
		t.Logf("compared %d catalog and row lines and %d pg_dump lines", len(want), len(wantDump))
		for _, l := range only(want, got) {
			t.Errorf("only in the migrated database: %s", l)
		}
		for _, l := range only(got, want) {
			t.Errorf("only in the cloned database: %s", l)
		}
		if !slices.Equal(wantDump, gotDump) {
			t.Errorf("pg_dump differs\nonly migrated: %q\nonly cloned: %q", only(wantDump, gotDump), only(gotDump, wantDump))
		}

		// The comparison sees what a bare copy loses: without the repeated revoke PUBLIC keeps TEMPORARY.
		tmpl, err := s.template(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		bare, err := s.copyDatabase(context.Background(), tmpl)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { bare.drop(context.Background()) })
		raw, rawDump := snapshot(t, bare)
		if !slices.Contains(only(raw, want), "database effective privileges: activediq_app TEMPORARY=t") {
			t.Errorf("a bare copy was not told apart: %q", only(raw, want))
		}
		if slices.Equal(wantDump, rawDump) {
			t.Error("pg_dump did not tell a bare copy apart")
		}
	})
}

// A clone is a database of its own: what one test writes or breaks reaches neither another clone nor the
// template.
func TestClonesAreIndependent(t *testing.T) {
	EachVersion(t, func(t *testing.T, s *Server) {
		ctx := context.Background()
		a := s.NewMigratedDatabase(t)
		if err := a.ExecOwner(ctx, `CREATE TABLE public.only_here (n int)`); err != nil {
			t.Fatal(err)
		}
		b := s.NewMigratedDatabase(t)
		got, err := b.OwnerStrings(ctx, `SELECT coalesce(to_regclass('public.only_here')::text, 'absent')`)
		if err != nil || len(got) != 1 || got[0] != "absent" {
			t.Fatalf("a table of one clone in the next: %q %v", got, err)
		}
	})
}

// TestMain removes the containers the package's tests leave running. MainIsolated: TestClonedDatabaseEqualsMigrated
// runs pg_dump inside the server's container (docker exec), which a shared server attached by address has not.
func TestMain(m *testing.M) { os.Exit(MainIsolated(m)) }
