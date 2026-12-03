package migrations_test

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/migrations"
)

// sequence returns the migration files whose names keep() accepts.
func sequence(t *testing.T, keep func(string) bool) fstest.MapFS {
	t.Helper()
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	out := fstest.MapFS{}
	for _, n := range names {
		if !keep(n) {
			continue
		}
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		out[n] = &fstest.MapFile{Data: b}
	}
	return out
}

// Upgrade proof for 0112 (T-1176): a database at 0111 whose group closure has rows deeper than one hop, in
// several tenants, upgrades through every later migration. The owner is bound by FORCE ROW LEVEL SECURITY with
// no app.tenant_id, so a backfill without the NO FORCE window updates nothing and the new CHECK then fails.
func TestMigration0112UpgradeBackfillsParentGuidInEveryTenant(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n < "0112" })); err != nil {
			t.Fatal(err)
		}
		// The admin role bypasses RLS: it seeds and reads every tenant's rows.
		a, err := d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close(ctx)
		exec := func(q string, args ...any) {
			t.Helper()
			if _, err := a.Exec(ctx, q, args...); err != nil {
				t.Fatal(err)
			}
		}
		id := func(tenant, kind, n int) string {
			return fmt.Sprintf("00000000-0000-4000-8000-%04d%04d%04d", tenant, kind, n)
		}
		// Depth of the chain under one group, per tenant: two deep tenants and one that has direct members only.
		depths := []int{5, 3, 1}
		for i, deepest := range depths {
			tid, conn, group := id(i, 1, 0), id(i, 2, 0), id(i, 3, 0)
			exec(`INSERT INTO public.tenants (id, name) VALUES ($1::uuid, 'upgrade')`, tid)
			exec(`INSERT INTO public.connections (tenant_id, id, kind, display_name, credential_id, transport_security)
				VALUES ($1::uuid, $2::uuid, 'ad_forest', 'upgrade', $3::uuid, 'ldaps')`, tid, conn, id(i, 4, 0))
			via := []string{}
			for depth := 1; depth <= deepest; depth++ {
				member, edge := id(i, 5, depth), "nested"
				if depth == 1 {
					edge = "direct"
				}
				exec(`INSERT INTO public.inventory_group_members (tenant_id, connection_id, group_guid, member_guid, edge_kind, depth, via)
					VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6, $7::text[]::uuid[])`, tid, conn, group, member, edge, depth, via)
				via = append(via, member)
			}
		}
		rows := func(expr string) []string {
			t.Helper()
			var out []string
			if err := a.QueryRow(ctx, `SELECT array_agg(concat_ws(' ', tenant_id, group_guid, member_guid, depth, coalesce((`+expr+`)::text, 'none'))
				ORDER BY tenant_id, group_guid, member_guid) FROM public.inventory_group_members`).Scan(&out); err != nil {
				t.Fatal(err)
			}
			return out
		}
		want := rows(`via[cardinality(via)]`)

		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n >= "0112" })); err != nil {
			t.Fatalf("upgrade of a database with data: %v", err)
		}

		got := rows(`parent_guid`)
		if strings.Join(got, "\n") != strings.Join(want, "\n") || len(got) != 9 {
			t.Fatalf("parent_guid after the upgrade (%d rows):\n%s\nwant (%d rows):\n%s", len(got), strings.Join(got, "\n"), len(want), strings.Join(want, "\n"))
		}
		var force, enabled, validated bool
		if err := a.QueryRow(ctx, `SELECT relforcerowsecurity, relrowsecurity FROM pg_class WHERE oid = 'public.inventory_group_members'::regclass`).Scan(&force, &enabled); err != nil || !force || !enabled {
			t.Errorf("row-level security is not back: force=%v enabled=%v %v", force, enabled, err)
		}
		if err := a.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conname = 'inventory_group_members_parent_depth_check'`).Scan(&validated); err != nil || !validated {
			t.Errorf("parent/depth CHECK validated = %v (%v)", validated, err)
		}
		// And the owner is bound again: with no tenant set it sees nothing.
		owner, err := d.OwnerStrings(ctx, `SELECT count(*)::text FROM public.inventory_group_members`)
		if err != nil || len(owner) != 1 || owner[0] != "0" {
			t.Errorf("the owner with no tenant sees %v rows (%v), want 0", owner, err)
		}
	})
}

// A migration runs as the table owner with no app.tenant_id, so under FORCE ROW LEVEL SECURITY any statement
// that reads or changes rows silently works on none of them. An empty database cannot show that. With
// row_security off PostgreSQL raises an error instead, on an empty database too, so every file is run that way.
//
// The listed files are the only ones that may raise it, and none of them is a safe case: each is an OPEN
// DEFECT in a migration that has already shipped to main. Do not add to the list: give the new migration the
// NO FORCE / FORCE window (0021, 0074, 0112) around the statement, an ADD FOREIGN KEY included.
var rowSecurityFlagged = map[string]string{
	// ADD FOREIGN KEY as the owner: the check of the existing rows sees none, so the key is recorded as valid
	// without them (TestAddForeignKeyUnderForcedRLSNeedsTheWindow). Later writes are still checked.
	"0009_connection_verifications.sql":               "open: existing rows were not checked against the new foreign key",
	"0012_inventory_writer.sql":                       "open: existing rows were not checked against the new foreign keys",
	"0029_tenant_fk_backfill.sql":                     "open: existing rows were not checked against the new foreign keys",
	"0085_authz_assignment_constraints_tenant_fk.sql": "open: existing rows were not checked against the new foreign keys",
	// Its INSERT ... SELECT gives existing tenant owners their tenant-wide root, and as written it adds none.
	"0037_authz_subjects.sql": "open: the backfill sees no rows",
}

func TestNoMigrationStatementRunsWithRowsHidden(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		names, err := fs.Glob(migrations.FS, "*.sql")
		if err != nil {
			t.Fatal(err)
		}
		flagged := map[string]bool{}
		for _, n := range names { // fs.Glob returns names in order
			one := sequence(t, func(x string) bool { return x == n })
			strict := maps.Clone(one)
			strict[n] = &fstest.MapFile{Data: []byte("BEGIN;\nSET LOCAL row_security = off;\n" + string(one[n].Data) + "\n;COMMIT;\n")}
			err := d.Apply(ctx, strict)
			if err == nil {
				continue
			}
			if !strings.Contains(err.Error(), "would be affected by row-level security policy") {
				t.Fatal(err)
			}
			flagged[n] = true
			if rowSecurityFlagged[n] == "" {
				t.Errorf("%s: a statement would silently skip the rows row-level security hides from the migration role: %v", n, err)
			}
			if err := d.Apply(ctx, one); err != nil {
				t.Fatal(err)
			}
		}
		for n, why := range rowSecurityFlagged {
			if !flagged[n] {
				t.Errorf("%s (%s) is listed but no longer flagged: delete its entry", n, why)
			}
		}
	})
}

// Why an ADD FOREIGN KEY needs the window too: as the owner under FORCE, PostgreSQL adds the key without an
// error and marks it valid although a row breaks it. Inside the window it refuses.
func TestAddForeignKeyUnderForcedRLSNeedsTheWindow(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		run := func(qs ...string) {
			t.Helper()
			for _, q := range qs {
				if err := d.ExecOwner(ctx, q); err != nil {
					t.Fatal(err)
				}
			}
		}
		run(`CREATE TABLE p (tenant_id uuid NOT NULL, id int NOT NULL, PRIMARY KEY (tenant_id, id))`,
			`CREATE TABLE c (tenant_id uuid NOT NULL, p_id int NOT NULL)`)
		a, err := d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close(ctx)
		if _, err := a.Exec(ctx, `INSERT INTO c VALUES ('00000000-0000-4000-8000-0000000000a1', 7)`); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"p", "c"} {
			run(`ALTER TABLE `+table+` ENABLE ROW LEVEL SECURITY`, `ALTER TABLE `+table+` FORCE ROW LEVEL SECURITY`,
				`CREATE POLICY only_tenant ON `+table+` USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid)`)
		}
		const addKey = `ALTER TABLE c ADD CONSTRAINT c_p_fkey FOREIGN KEY (tenant_id, p_id) REFERENCES p (tenant_id, id)`
		run(addKey)
		var validated bool
		if err := a.QueryRow(ctx, `SELECT convalidated FROM pg_constraint WHERE conname = 'c_p_fkey'`).Scan(&validated); err != nil || !validated {
			t.Fatalf("expected the hazard: the broken key is recorded as valid (%v %v)", validated, err)
		}
		run(`ALTER TABLE c DROP CONSTRAINT c_p_fkey`, `ALTER TABLE p NO FORCE ROW LEVEL SECURITY`, `ALTER TABLE c NO FORCE ROW LEVEL SECURITY`)
		if err := d.ExecOwner(ctx, addKey); err == nil || !strings.Contains(err.Error(), "c_p_fkey") {
			t.Fatalf("inside the window the row that breaks the key must stop it, got %v", err)
		}
	})
}
