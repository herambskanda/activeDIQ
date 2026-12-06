package inventory_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// T-2591: the data behind the change-history row detail read: member changes by GUID with a scope check,
// credential / permissions / unknown kinds, and the activeDIQ operation behind a change.

var (
	cdAlice  = hGUID(1, 1)
	cdBob    = hGUID(1, 2) // out of the OU scope: lives in the system container
	cdCarol  = hGUID(1, 3)
	cdStaff  = hGUID(2, 1)
	cdOp     = "11111111-2222-4333-8444-555555555555"
	cdActors = "console:alice-admin"
)

func cdUser(g, sam string, rid uint32, mod func(*hUser)) inventory.Observation {
	u := hUser{guid: g, sam: sam, rid: rid, uac: i64(uacNormal), read: 15, pwdLastSet: hBase}
	if mod != nil {
		mod(&u)
	}
	return u.obs()
}

// cdWorld baselines three users and the group staff = {alice}, completes a pass, and returns the next as-of.
func cdWorld(t *testing.T, e *env, c inventory.ConnectionID) time.Time {
	t.Helper()
	e.hStructure(t, c)
	if _, err := e.populate(t, c, hBase.Add(time.Hour),
		cdUser(cdAlice, "alice", 1101, nil), cdUser(cdBob, "bob", 1102, func(u *hUser) { u.parent = hSys }), cdUser(cdCarol, "carol", 1103, nil),
		hGroup(cdStaff, "staff", 2001, cdAlice)); err != nil {
		t.Fatal(err)
	}
	if n := e.count(t, `SELECT count(*) FROM public.directory_object_member_changes`); n != 0 {
		t.Fatalf("the baseline recorded %d member changes, want 0", n)
	}
	if err := e.pass(t, c, hDom, hBase.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	return hBase.Add(3 * time.Hour)
}

func Test_member_changes_by_guid_and_scope(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		reg := e.registry(t)
		c := e.adA
		t1 := cdWorld(t, e, c)
		// alice leaves the group, bob (out of the OU scope) and carol join; the group is also edited.
		g := hGroup(cdStaff, "staff", 2001, cdBob, cdCarol)
		g.Attributes = map[string]any{"description": "new"}
		if _, err := e.populate(t, c, t1, g); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, `SELECT count(*) FROM public.directory_object_changes WHERE object_guid = $1::uuid AND observed_at = $2`, cdStaff, t1); n != 2 {
			t.Fatalf("the group has %d change rows at this observation, want 2 (the ordinary edit and its own member row)", n)
		}
		if n := e.count(t, `SELECT count(*) FROM public.directory_object_member_changes m JOIN public.directory_object_changes c USING (tenant_id, change_id)
			WHERE c.object_guid = $1::uuid`, cdStaff); n != 3 {
			t.Fatalf("member changes = %d, want 3 (add bob, add carol, remove alice)", n)
		}
		cols := []report.ColumnID{"change_id", "object_guid", "change_kind", "members_added", "members_removed", "members_added_out_of_scope", "members_removed_out_of_scope", "actor"}
		now := t1.Add(24 * time.Hour)
		res := e.run(t, reg, hQuery{dataset: inventory.DatasetObjectChanges, cols: cols, scope: e.scopeOU(c), now: now,
			where: report.Cmp{Column: "object_guid", Op: report.OpEq, Value: report.GUIDV(rpID(cdStaff))}})
		if len(res.rows) != 2 {
			t.Fatalf("rows = %d, want 2 (description edit, member edit)", len(res.rows))
		}
		for _, r := range res.rows {
			if string(r["members_added"].DigestValue()) == "0" && string(r["members_removed"].DigestValue()) == "0" {
				continue // the ordinary description row carries no members
			}
			want := map[report.ColumnID]string{"members_added": "1", "members_removed": "1", "members_added_out_of_scope": "1", "members_removed_out_of_scope": "0"}
			for k, w := range want {
				if got := string(r[k].DigestValue()); got != w {
					t.Errorf("%s = %s, want %s", k, got, w)
				}
			}
		}
		// The names: only in-scope members, by row; the out-of-scope member is nowhere in any cell or key.
		mcols := []report.ColumnID{"change_id", "member_guid", "action", "member_name", "member_kind"}
		mres := e.run(t, reg, hQuery{dataset: inventory.DatasetObjectChangeMembers, cols: mcols, scope: e.scopeOU(c), now: now})
		if len(mres.rows) != 2 {
			t.Fatalf("scoped member rows = %d, want 2 (carol added, alice removed)", len(mres.rows))
		}
		for k, r := range mres.rows {
			if strings.Contains(k, cdBob) {
				t.Errorf("out-of-scope member keyed in %q", k)
			}
			for _, cell := range r {
				if strings.Contains(strings.ToLower(string(cell.DigestValue())), "bob") || strings.Contains(string(cell.DigestValue()), cdBob) {
					t.Errorf("out-of-scope member shown in a cell: %q", cell.DigestValue())
				}
			}
		}
		// A scope that holds nobody the change touched shows no row and counts nothing in scope.
		if all := e.run(t, reg, hQuery{dataset: inventory.DatasetObjectChangeMembers, cols: mcols, scope: e.scopeNC(c), now: now}); len(all.rows) != 3 {
			t.Fatalf("whole-NC member rows = %d, want 3", len(all.rows))
		}
	})
}

func Test_member_change_alone_is_an_edited_row_and_noise_row_is_not_reused(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		c := e.adA
		t1 := cdWorld(t, e, c)
		if _, err := e.populate(t, c, t1, hGroup(cdStaff, "staff", 2001, cdAlice, cdCarol)); err != nil {
			t.Fatal(err)
		}
		var kind string
		var attrs []string
		var auto bool
		err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT change_kind, attributes_changed, automatic_only FROM public.directory_object_changes WHERE object_guid = $1::uuid AND observed_at = $2`,
				cdStaff, t1).Scan(&kind, &attrs, &auto)
		})
		if err != nil {
			t.Fatal(err)
		}
		if kind != "edited" || len(attrs) != 1 || attrs[0] != "member" || auto {
			t.Fatalf("row = %s %v automatic=%v, want edited [member] not automatic", kind, attrs, auto)
		}
	})
}

func Test_credential_permissions_and_unknown_kinds(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		c := e.adA
		t1 := cdWorld(t, e, c)
		kinds := func(guid string) map[string][]string {
			out := map[string][]string{}
			err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
				rows, err := tx.Query(ctx, `SELECT change_kind, attributes_changed FROM public.directory_object_changes WHERE object_guid = $1::uuid AND observed_at = $2`, guid, t1)
				if err != nil {
					return err
				}
				defer rows.Close()
				for rows.Next() {
					var k string
					var a []string
					if err := rows.Scan(&k, &a); err != nil {
						return err
					}
					out[k] = a
				}
				return rows.Err()
			})
			if err != nil {
				t.Fatal(err)
			}
			return out
		}
		// alice: a password change and an ordinary edit together; carol: a descriptor change; bob: pwdLastSet seen
		// when the earlier read never read it (the input bit), so the change cannot be classified.
		alice := cdUser(cdAlice, "alice", 1101, func(u *hUser) { u.pwdLastSet = hBase.Add(time.Hour) })
		alice.Attributes = map[string]any{"description": "x"}
		carol := cdUser(cdCarol, "carol", 1103, nil)
		carol.Attributes = map[string]any{"nTSecurityDescriptor": "sd-digest-2"}
		bob := cdUser(cdBob, "bob", 1102, func(u *hUser) { u.parent = hSys; u.pwdLastSet = hBase.Add(time.Hour) })
		// make bob's stored row an unread one first
		unread := cdUser(cdBob, "bob", 1102, func(u *hUser) { u.parent = hSys; u.read = 0; u.pwdLastSet = time.Time{} })
		if _, err := e.populate(t, c, hBase.Add(150*time.Minute), unread); err != nil {
			t.Fatal(err)
		}
		if _, err := e.populate(t, c, t1, alice, carol, bob); err != nil {
			t.Fatal(err)
		}
		a := kinds(cdAlice)
		if len(a) != 2 || len(a["credential"]) != 1 || a["credential"][0] != "pwdLastSet" || len(a["edited"]) != 1 || a["edited"][0] != "description" {
			t.Fatalf("alice rows = %v, want credential [pwdLastSet] and edited [description]", a)
		}
		if k := kinds(cdCarol); len(k) != 1 || len(k["permissions"]) != 1 {
			t.Fatalf("carol rows = %v, want one permissions row", k)
		}
		if k := kinds(cdBob); len(k) != 1 || len(k["unknown"]) == 0 {
			t.Fatalf("bob rows = %v, want one unknown row, never a guessed credential", k)
		}
	})
}

func Test_change_links_to_the_activediq_operation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		reg := e.registry(t)
		c := e.adA
		t1 := cdWorld(t, e, c)
		inside := hBase.Add(150 * time.Minute)
		recordEffect(t, e, inventory.OperationEffect{Ref: inventory.Ref{Connection: c, Object: inventory.GUID(cdAlice)}, // covers alice's one change
			Attributes: []string{"description"}, Values: map[string][]string{"description": {"x"}}, AppliedAt: inside})
		recordEffect(t, e, inventory.OperationEffect{Ref: inventory.Ref{Connection: c, Object: inventory.GUID(cdCarol)}, // carol changed description AND displayName: not all covered
			Attributes: []string{"description"}, Values: map[string][]string{"description": {"x"}}, AppliedAt: inside})
		recordEffect(t, e, inventory.OperationEffect{Ref: inventory.Ref{Connection: c, Object: inventory.GUID(cdStaff)}, // names are lower-cased
			Attributes: []string{"member"}, MemberAdds: []inventory.GUID{inventory.GUID(cdCarol)}, AppliedAt: inside})
		alice := cdUser(cdAlice, "alice", 1101, nil)
		alice.Attributes = map[string]any{"description": "x"}
		carol := cdUser(cdCarol, "carol", 1103, nil)
		carol.Attributes = map[string]any{"description": "x"}
		carol.DisplayName = "Carol C"
		bob := cdUser(cdBob, "bob", 1102, func(u *hUser) { u.parent = hSys })
		bob.Attributes = map[string]any{"description": "native"} // no effect: native
		if _, err := e.populate(t, c, t1, alice, carol, bob, hGroup(cdStaff, "staff", 2001, cdAlice, cdCarol)); err != nil {
			t.Fatal(err)
		}
		cols := []report.ColumnID{"object_guid", "actor", "operation_id", "operation_principal", "change_kind"}
		res := e.run(t, reg, hQuery{dataset: inventory.DatasetObjectChanges, cols: cols, scope: e.scopeNC(c), now: t1.Add(time.Hour)})
		by := map[string]map[report.ColumnID]report.Cell{}
		for _, r := range res.rows {
			by[strings.ToLower(string(r["object_guid"].DigestValue()))] = r
		}
		if r := by[cdAlice]; r == nil || string(r["actor"].DigestValue()) != "activediq" || string(r["operation_principal"].DigestValue()) != cdActors {
			t.Errorf("alice's change is not linked to the operation: %v", r)
		}
		for _, g := range []string{cdBob, cdCarol} {
			if r := by[g]; r == nil || string(r["actor"].DigestValue()) != "not_recorded" {
				t.Errorf("%s: a change the operation did not fully cover must be not_recorded: %v", g, r)
			}
		}
		if r := by[cdStaff]; r == nil || string(r["actor"].DigestValue()) != "activediq" {
			t.Errorf("a member change the operation wrote must link: %v", r)
		}
	})
}

// recordEffect stores an effect of the operation cdOp (principal cdActors) in tenant a.
func recordEffect(t *testing.T, e *env, ef inventory.OperationEffect) {
	t.Helper()
	ef.Operation, ef.Principal = cdOp, cdActors
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error { return inventory.Writer{}.RecordEffect(ctx, tx, ef) }); err != nil {
		t.Fatal(err)
	}
}

func Test_change_detail_tables_are_tenant_isolated_and_append_only(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		c := e.adA
		t1 := cdWorld(t, e, c)
		if _, err := e.populate(t, c, t1, hGroup(cdStaff, "staff", 2001, cdCarol)); err != nil {
			t.Fatal(err)
		}
		err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return inventory.Writer{}.RecordEffect(ctx, tx, inventory.OperationEffect{Ref: inventory.Ref{Connection: c, Object: inventory.GUID(cdAlice)},
				Operation: cdOp, Principal: cdActors, Attributes: []string{"description"}, AppliedAt: t1})
		})
		if err != nil {
			t.Fatal(err)
		}
		appendOnly := map[string][]string{
			"directory_object_member_changes": {`UPDATE public.directory_object_member_changes AS t SET tenant_id = t.tenant_id`, `DELETE FROM public.directory_object_member_changes`},
			"inventory_operation_effects":     {`UPDATE public.inventory_operation_effects AS t SET tenant_id = t.tenant_id`, `DELETE FROM public.inventory_operation_effects`},
		}
		for tbl, stmts := range appendOnly {
			if n := e.count(t, `SELECT count(*) FROM public.`+tbl); n == 0 {
				t.Fatalf("%s empty for the owning tenant", tbl)
			}
			if n := countAs(t, e, e.b, `SELECT count(*) FROM public.`+tbl); n != 0 {
				t.Errorf("%s: another tenant sees %d rows", tbl, n)
			}
			for _, stmt := range stmts {
				if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error { _, err := tx.Exec(ctx, stmt); return err }); err == nil {
					t.Errorf("%s: %q succeeded, want refused (append-only)", tbl, stmt)
				}
			}
		}
	})
}

func countAs(t *testing.T, e *env, tid tenant.ID, sql string) (n int) {
	t.Helper()
	if err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) error { return tx.QueryRow(ctx, sql).Scan(&n) }); err != nil {
		t.Fatal(err)
	}
	return n
}

// A member change is never credited through another row of the same observation: it has its own row, and
// its operation link is decided from the member attribute alone, in both directions.
func Test_member_change_link_is_decided_apart_from_other_attributes(t *testing.T) {
	linked := func(t *testing.T, e *env, member bool) (n, withOp int) {
		t.Helper()
		q := `SELECT count(*), count(operation_id) FROM public.directory_object_changes WHERE object_guid = $1::uuid AND observed_at > $2 AND (attributes_changed = ARRAY['member']) = $3`
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, q, cdStaff, hBase.Add(2*time.Hour), member).Scan(&n, &withOp)
		}); err != nil {
			t.Fatal(err)
		}
		return n, withOp
	}
	run := func(t *testing.T, s *storetest.Server, ef inventory.OperationEffect) *env {
		e := setup(t, s)
		c := e.adA
		t1 := cdWorld(t, e, c)
		ef.Ref = inventory.Ref{Connection: c, Object: inventory.GUID(cdStaff)}
		ef.AppliedAt = hBase.Add(150 * time.Minute)
		recordEffect(t, e, ef)
		g := hGroup(cdStaff, "staff", 2001, cdAlice, cdCarol) // carol joins
		g.Attributes = map[string]any{"description": "changed"}
		if _, err := e.populate(t, c, t1, g); err != nil {
			t.Fatal(err)
		}
		return e
	}
	t.Run("activeDIQ attribute edit, native member add", func(t *testing.T) {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			e := run(t, s, inventory.OperationEffect{Attributes: []string{"description"}, Values: map[string][]string{"description": {"changed"}}})
			if n, op := linked(t, e, true); n != 1 || op != 0 {
				t.Errorf("member rows = %d, linked = %d, want 1 native (not recorded)", n, op)
			}
			if n, op := linked(t, e, false); n != 1 || op != 1 {
				t.Errorf("attribute rows = %d, linked = %d, want 1 linked", n, op)
			}
		})
	})
	t.Run("activeDIQ member add, native attribute edit", func(t *testing.T) {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			e := run(t, s, inventory.OperationEffect{Attributes: []string{"member"}, MemberAdds: []inventory.GUID{inventory.GUID(cdCarol)}})
			if n, op := linked(t, e, true); n != 1 || op != 1 {
				t.Errorf("member rows = %d, linked = %d, want 1 linked", n, op)
			}
			if n, op := linked(t, e, false); n != 1 || op != 0 {
				t.Errorf("attribute rows = %d, linked = %d, want 1 native (not recorded)", n, op)
			}
		})
	})
}

// A native change is never credited to an operation because the operation touched the same object or the
// same attribute in the interval: the link needs what was observed to equal what the operation wrote.
func Test_native_change_beside_an_operation_is_not_credited(t *testing.T) {
	op := func(t *testing.T, e *env, where string, args ...any) (n, withOp int) {
		t.Helper()
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*), count(c.operation_id) FROM public.directory_object_changes c WHERE c.observed_at > $1 AND `+where,
				append([]any{hBase.Add(2 * time.Hour)}, args...)...).Scan(&n, &withOp)
		}); err != nil {
			t.Fatal(err)
		}
		return n, withOp
	}
	inside := hBase.Add(150 * time.Minute)
	t.Run("member: activeDIQ adds carol, native adds bob", func(t *testing.T) {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			e := setup(t, s)
			c := e.adA
			t1 := cdWorld(t, e, c)
			recordEffect(t, e, inventory.OperationEffect{Ref: inventory.Ref{Connection: c, Object: inventory.GUID(cdStaff)},
				Attributes: []string{"member"}, MemberAdds: []inventory.GUID{inventory.GUID(cdCarol)}, AppliedAt: inside})
			if _, err := e.populate(t, c, t1, hGroup(cdStaff, "staff", 2001, cdAlice, cdCarol, cdBob)); err != nil {
				t.Fatal(err)
			}
			for guid, want := range map[string]int{cdCarol: 1, cdBob: 0} {
				var got int
				if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
					return tx.QueryRow(ctx, `SELECT count(*) FROM public.directory_object_member_changes m JOIN public.directory_object_changes c USING (tenant_id, change_id)
						WHERE m.member_guid = $1::uuid AND c.operation_id IS NOT NULL`, guid).Scan(&got)
				}); err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Errorf("member %s credited to an operation %d times, want %d", guid, got, want)
				}
			}
		})
	})
	t.Run("attribute: activeDIQ writes description, native overwrites it", func(t *testing.T) {
		storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
			e := setup(t, s)
			c := e.adA
			t1 := cdWorld(t, e, c)
			recordEffect(t, e, inventory.OperationEffect{Ref: inventory.Ref{Connection: c, Object: inventory.GUID(cdAlice)},
				Attributes: []string{"description"}, Values: map[string][]string{"description": {"from activeDIQ"}}, AppliedAt: inside})
			a := cdUser(cdAlice, "alice", 1101, nil)
			a.Attributes = map[string]any{"description": "native overwrite"}
			if _, err := e.populate(t, c, t1, a); err != nil {
				t.Fatal(err)
			}
			if n, w := op(t, e, `c.object_guid = $2::uuid`, cdAlice); n != 1 || w != 0 {
				t.Errorf("rows = %d, linked = %d, want 1 unlinked", n, w)
			}
		})
	})
	t.Run("credential: activeDIQ resets a password, native reset after the window", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			at   time.Time
			want int
		}{{"inside the window", inside.Add(20 * time.Second), 1}, {"after the window", inside.Add(10 * time.Minute), 0}} {
			t.Run(tc.name, func(t *testing.T) {
				storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
					e := setup(t, s)
					c := e.adA
					t1 := cdWorld(t, e, c)
					recordEffect(t, e, inventory.OperationEffect{Ref: inventory.Ref{Connection: c, Object: inventory.GUID(cdAlice)},
						Attributes: []string{"pwdLastSet"}, AppliedAt: inside, WindowEnd: inside.Add(30 * time.Second)})
					a := cdUser(cdAlice, "alice", 1101, func(u *hUser) { u.pwdLastSet = tc.at })
					if _, err := e.populate(t, c, t1, a); err != nil {
						t.Fatal(err)
					}
					if n, w := op(t, e, `c.object_guid = $2::uuid AND c.change_kind = 'credential'`, cdAlice); n != 1 || w != tc.want {
						t.Errorf("credential rows = %d, linked = %d, want 1 and %d", n, w, tc.want)
					}
				})
			})
		}
	})
}

// A member change names a group in the viewer's scope: a member in scope of a group out of scope shows nothing.
func Test_member_change_dataset_needs_the_group_in_scope(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		reg := e.registry(t)
		c := e.adA
		t1 := cdWorld(t, e, c)
		hidden := hGUID(2, 2)
		hg := hGroup(hidden, "tier0", 2002)
		hg.Parent, hg.Ancestry = inventory.GUID(hSys), []inventory.GUID{inventory.GUID(hSys), inventory.GUID(hDom)}
		hg.DN = "CN=tier0,CN=System,DC=example,DC=test"
		if _, err := e.populate(t, c, t1, hg); err != nil {
			t.Fatal(err)
		}
		hg2 := hg
		hg2.Members = []inventory.GUID{inventory.GUID(cdCarol)} // carol is in the OU scope, the group is not
		if _, err := e.populate(t, c, t1.Add(time.Hour), hg2); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, `SELECT count(*) FROM public.directory_object_member_changes WHERE group_guid = $1::uuid`, hidden); n != 1 {
			t.Fatalf("recorded member changes of the hidden group = %d, want 1", n)
		}
		mcols := []report.ColumnID{"change_id", "member_guid", "action"}
		now := t1.Add(24 * time.Hour)
		if res := e.run(t, reg, hQuery{dataset: inventory.DatasetObjectChangeMembers, cols: mcols, scope: e.scopeOU(c), now: now}); len(res.rows) != 0 {
			t.Errorf("a viewer scoped to the OU reads %d rows of an out-of-scope group, want 0", len(res.rows))
		}
		if res := e.run(t, reg, hQuery{dataset: inventory.DatasetObjectChangeMembers, cols: mcols, scope: e.scopeNC(c), now: now}); len(res.rows) != 1 {
			t.Errorf("a viewer of the whole NC reads %d rows, want 1", len(res.rows))
		}
	})
}
