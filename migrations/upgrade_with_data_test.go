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

// Upgrade proof for the help-desk verify migration (M2b-FIX0, F-M2b-3): a database at the migration before it,
// with an issued and a verified challenge in two tenants, upgrades through it; the issued one then verifies
// through helpdesk_cv_verify as the runtime role and the verified one is spent (the UPDATE Authorise runs). The
// admin role bypasses RLS and the guard's owner check, so it seeds the rows exactly as an old build left them.
func TestMigration0126UpgradeKeepsOpenChallenges(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n < "0126" })); err != nil {
			t.Fatal(err)
		}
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
		mac := func(b byte) []byte {
			m := make([]byte, 32)
			for i := range m {
				m[i] = b
			}
			return m
		}
		id := func(tenant, kind int) string {
			return fmt.Sprintf("00000000-0000-4000-8000-%04d%04d0000", tenant, kind)
		}
		for i := 0; i < 2; i++ {
			tid := id(i, 1)
			exec(`INSERT INTO public.tenants (id, name) VALUES ($1::uuid, 'upgrade')`, tid)
			ins := func(cid, guid string) {
				exec(`INSERT INTO public.helpdesk_caller_verifications (tenant_id, id, technician_id, connection_id, object_guid, factor,
  destination_masked, code_mac, trigger, created_at, expires_at)
VALUES ($1::uuid, $2::uuid, 'tech', $3::uuid, $4::uuid, 'email_otp', 'j***@example.com', $5, 'sheet_open', clock_timestamp(), clock_timestamp() + interval '4 minutes')`,
					tid, cid, id(i, 2), guid, mac(byte(7+i)))
			}
			ins(id(i, 3), id(i, 4)) // stays issued
			ins(id(i, 5), id(i, 6)) // will be verified before the upgrade
			exec(`UPDATE public.helpdesk_caller_verifications SET state = 'verified', attempts = 1, verified_at = clock_timestamp(),
  authorised_until = clock_timestamp() + interval '5 minutes' WHERE id = $1::uuid`, id(i, 5))
		}
		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n >= "0126" })); err != nil {
			t.Fatalf("upgrade of a database with open challenges: %v", err)
		}
		app, err := d.App(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer app.Close(ctx)
		for i := 0; i < 2; i++ {
			if _, err := app.Exec(ctx, `SELECT set_config('app.tenant_id', $1, false)`, id(i, 1)); err != nil {
				t.Fatal(err)
			}
			var outcome string
			if err := app.QueryRow(ctx, `SELECT outcome FROM public.helpdesk_cv_verify($1::uuid, 'tech', $2)`, id(i, 3), mac(byte(7+i))).Scan(&outcome); err != nil || outcome != "verified" {
				t.Errorf("tenant %d: the open challenge: outcome %q (%v)", i, outcome, err)
			}
			tag, err := app.Exec(ctx, `UPDATE public.helpdesk_caller_verifications SET state = 'consumed', consumed_at = clock_timestamp(), consumed_operation = 'op'
WHERE tenant_id = $1::uuid AND id = $2::uuid AND state = 'verified'`, id(i, 1), id(i, 5))
			if err != nil || tag.RowsAffected() != 1 {
				t.Errorf("tenant %d: the verified challenge was not spendable: %v", i, err)
			}
		}
	})
}

// Upgrade proof for 0129 (M2a-RDN): stored change-history results can hold the DN of an earlier move, so the
// upgrade expires those runs and their exports in every tenant and leaves every other report's alone.
func TestMigration0129UpgradeExpiresChangeHistoryResults(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewDatabase(t)
		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n < "0129" })); err != nil {
			t.Fatal(err)
		}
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
		id := func(tenant, n int) string { return fmt.Sprintf("00000000-0000-4000-8000-%06d%06d", tenant, n) }
		// seed inserts run n in state st with export 100+n in state xs, through the guarded state edges.
		seed := func(tid string, tenant, n int, def, st, xs string) {
			exec(`INSERT INTO public.report_runs (tenant_id, id, definition_id, definition_version, definition_sha256, preset, params,
  query_hash, scope_fingerprint, runner_account, chain, state, columns)
VALUES ($1::uuid, $2::uuid, $3, 1, decode(repeat('01', 32), 'hex'), 'p', '{}', decode(repeat('02', 32), 'hex'),
  decode(repeat('03', 32), 'hex'), $2::uuid, '{}', 'queued', '[]')`, tid, id(tenant, n), def)
			if st == "succeeded" {
				exec(`UPDATE public.report_runs SET state = 'running' WHERE tenant_id = $1::uuid AND id = $2::uuid`, tid, id(tenant, n))
				exec(`UPDATE public.report_runs SET state = 'succeeded', row_count = 0, digest = decode(repeat('04', 32), 'hex'),
  as_of = now(), expires_at = now() + interval '7 days' WHERE tenant_id = $1::uuid AND id = $2::uuid`, tid, id(tenant, n))
			}
			exec(`INSERT INTO public.report_exports (tenant_id, id, run_id, format, state, created_by, chain, blob_key, expires_at)
VALUES ($1::uuid, $2::uuid, $3::uuid, 'csv', 'queued', $3::uuid, '{}', 'k', now() + interval '7 days')`, tid, id(tenant, 100+n), id(tenant, n))
			if xs == "succeeded" {
				exec(`UPDATE public.report_exports SET state = 'running' WHERE tenant_id = $1::uuid AND id = $2::uuid`, tid, id(tenant, 100+n))
				exec(`UPDATE public.report_exports SET state = 'succeeded', row_count = 0, digest = decode(repeat('04', 32), 'hex'), byte_size = 1,
  file_sha256 = decode(repeat('05', 32), 'hex'), file_name = 'f', finished_at = now() WHERE tenant_id = $1::uuid AND id = $2::uuid`, tid, id(tenant, 100+n))
			}
		}
		for tenant := range 2 {
			tid := id(tenant, 999)
			exec(`INSERT INTO public.tenants (id, name) VALUES ($1::uuid, 'upgrade')`, tid)
			for i, def := range []string{"usr-06", "cmp-03", "grp-05", "ctc-02", "ou-02"} {
				seed(tid, tenant, i, def, "succeeded", "succeeded")
			}
			seed(tid, tenant, 5, "usr-06", "queued", "queued")
			seed(tid, tenant, 6, "usr-01", "succeeded", "succeeded")
			seed(tid, tenant, 7, "usr-01", "queued", "queued")
		}
		if err := d.Apply(ctx, sequence(t, func(n string) bool { return n >= "0129" })); err != nil {
			t.Fatalf("upgrade of a database with stored reports: %v", err)
		}
		state := func(table, rid string) (st string, due bool) {
			t.Helper()
			if err := a.QueryRow(ctx, `SELECT state, COALESCE(expires_at <= now(), false) FROM public.`+table+` WHERE id = $1::uuid`, rid).Scan(&st, &due); err != nil {
				t.Fatal(err)
			}
			return
		}
		for tenant := range 2 {
			for n, want := range []struct {
				run, export string
				due         bool
			}{
				{"expired", "expired", true}, {"expired", "expired", true}, {"expired", "expired", true}, {"expired", "expired", true},
				{"expired", "expired", true}, {"queued", "failed", true}, {"succeeded", "succeeded", false}, {"queued", "queued", false},
			} {
				if st, _ := state("report_runs", id(tenant, n)); st != want.run {
					t.Errorf("tenant %d run %d: %s, want %s", tenant, n, st, want.run)
				}
				if st, due := state("report_exports", id(tenant, 100+n)); st != want.export || due != want.due {
					t.Errorf("tenant %d export %d: %s due=%v, want %s due=%v", tenant, n, st, due, want.export, want.due)
				}
			}
		}
		// Row security is forced again on both tables.
		for _, table := range []string{"report_runs", "report_exports"} {
			var forced bool
			if err := a.QueryRow(ctx, `SELECT relforcerowsecurity FROM pg_class WHERE oid = ('public.' || $1)::regclass`, table).Scan(&forced); err != nil {
				t.Fatal(err)
			}
			if !forced {
				t.Errorf("%s: row security is no longer forced", table)
			}
		}
		// The guards are back on.
		if _, err := a.Exec(ctx, `UPDATE public.report_exports SET state = 'succeeded' WHERE id = $1::uuid`, id(0, 100)); err == nil {
			t.Error("an expired export was revived: report_exports_guard is off")
		}
		if _, err := a.Exec(ctx, `UPDATE public.report_runs SET state = 'succeeded' WHERE id = $1::uuid`, id(0, 0)); err == nil {
			t.Error("an expired run was revived: report_runs_guard is off")
		}
	})
}
