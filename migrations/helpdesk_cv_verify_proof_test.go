package migrations_test

import (
	"context"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// F-M2b-3 (M2b-FIX0). The migration's surface, asserted in the catalog: the runtime role cannot read code_mac,
// can read every other column and can call the verify function; PUBLIC cannot; the function is SECURITY DEFINER,
// owned by activediq_owner, with a pinned search_path; and the runtime role is not a member of the owner.
func TestHelpdeskCvVerifyProofSurface(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		d := s.NewMigratedDatabase(t)
		a, err := d.Admin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close(ctx)
		const tbl = "public.helpdesk_caller_verifications"
		if err := mustBool(ctx, a, false, `SELECT has_column_privilege('activediq_app', '`+tbl+`', 'code_mac', 'SELECT')`); err != nil {
			t.Errorf("code_mac: %v", err)
		}
		var readable, columns int
		if err := a.QueryRow(ctx, `SELECT count(*) FILTER (WHERE has_column_privilege('activediq_app', '`+tbl+`', attname, 'SELECT')), count(*)
FROM pg_attribute WHERE attrelid = '`+tbl+`'::regclass AND attnum > 0 AND NOT attisdropped`).Scan(&readable, &columns); err != nil {
			t.Fatal(err)
		}
		if columns != readable+1 {
			t.Errorf("the runtime role reads %d of %d columns, want every column but code_mac", readable, columns)
		}
		if err := mustBool(ctx, a, false, `SELECT has_table_privilege('activediq_app', '`+tbl+`', 'SELECT')`); err != nil {
			t.Errorf("table-wide SELECT: %v", err)
		}
		const fn = `public.helpdesk_cv_verify(uuid,text,bytea)`
		if err := mustBool(ctx, a, true, `SELECT has_function_privilege('activediq_app', '`+fn+`', 'EXECUTE')`); err != nil {
			t.Errorf("app EXECUTE: %v", err)
		}
		var publicExec bool
		if err := a.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_proc p, aclexplode(p.proacl) x WHERE p.oid = '`+fn+`'::regprocedure AND x.grantee = 0 AND x.privilege_type = 'EXECUTE')`).Scan(&publicExec); err != nil || publicExec {
			t.Errorf("PUBLIC can execute the function (%v)", err)
		}
		var secdef bool
		var owner string
		var config []string
		if err := a.QueryRow(ctx, `SELECT p.prosecdef, pg_get_userbyid(p.proowner), coalesce(p.proconfig, '{}') FROM pg_proc p WHERE p.oid = '`+fn+`'::regprocedure`).Scan(&secdef, &owner, &config); err != nil {
			t.Fatal(err)
		}
		if !secdef || owner != storetest.OwnerRole {
			t.Errorf("secdef=%v owner=%s", secdef, owner)
		}
		pinned := false
		for _, c := range config {
			if c == "search_path=pg_catalog, pg_temp" {
				pinned = true
			}
		}
		if !pinned {
			t.Errorf("search_path is not pinned: %v", config)
		}
		if err := mustBool(ctx, a, false, `SELECT pg_has_role('activediq_app', 'activediq_owner', 'MEMBER')`); err != nil {
			t.Errorf("membership: %v", err)
		}
	})
}

// mustBool runs a one-row boolean query and reports a difference from want.
func mustBool(ctx context.Context, c *pgx.Conn, want bool, sql string) error {
	var got bool
	if err := c.QueryRow(ctx, sql).Scan(&got); err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("%s = %v, want %v", sql, got, want)
	}
	return nil
}
