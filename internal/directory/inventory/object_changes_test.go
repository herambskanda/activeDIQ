package inventory_test

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// M2a-F4 S3: the history read behind the History tab. It runs reportsql.CompileObjectHistory, the one scope
// renderer's fourth statement family, so a change is read only through the object's current, admitted row.

func (e *env) historyReader(t *testing.T) *inventory.ObjectHistoryReader {
	t.Helper()
	var r *inventory.ObjectHistoryReader
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		sc, err := reportsql.CatalogSchema(ctx, tx)
		if err != nil {
			return err
		}
		r, err = inventory.NewObjectHistoryReader(sc)
		return err
	}); err != nil {
		t.Fatalf("history reader: %v", err)
	}
	return r
}

func (e *env) listChanges(t *testing.T, r *inventory.ObjectHistoryReader, tid tenant.ID, scope authz.ReadScope, req inventory.ObjectChangesRequest) (inventory.ObjectChanges, error) {
	t.Helper()
	var out inventory.ObjectChanges
	err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) (err error) {
		out, err = r.ListObjectChanges(ctx, tx, tid, scope, req)
		return
	})
	return out, err
}

func chReq(kind, guid string) inventory.ObjectChangesRequest {
	return inventory.ObjectChangesRequest{Kind: kind, Object: rpID(guid), Limit: 50}
}

func chID(n int) string { return fmt.Sprintf("cccccccc-0000-4000-8000-%012d", n) }

// addChange writes one change row as the tenant (the populator is the real writer; these tests need exact times).
func (e *env) addChange(t *testing.T, conn inventory.ConnectionID, obj string, n int, kind string, at time.Time, attrs []string, dn, principal string) {
	t.Helper()
	if attrs == nil {
		attrs = []string{}
	}
	var op, pr any
	if principal != "" {
		op, pr = "dddddddd-0000-4000-8000-0000000000f1", principal
	}
	if err := e.exec(e.a, `INSERT INTO public.directory_object_changes (tenant_id, connection_id, change_id, object_guid, change_kind, object_kind, attributes_changed, dn, observed_at, operation_id, operation_principal)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid, $3::uuid, $4, 'user', $5::text[], $6, $7, $8::uuid, $9)`,
		string(conn), chID(n), obj, kind, attrs, dn, at, op, pr); err != nil {
		t.Fatalf("change %d: %v", n, err)
	}
}

func (e *env) addMemberChange(t *testing.T, conn inventory.ConnectionID, change int, group, member, action string, at time.Time) {
	t.Helper()
	if err := e.exec(e.a, `INSERT INTO public.directory_object_member_changes (tenant_id, connection_id, change_id, group_guid, member_guid, action, observed_at)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, $6)`,
		string(conn), chID(change), group, member, action, at); err != nil {
		t.Fatalf("member change: %v", err)
	}
}

func historyFixture(t *testing.T, s *storetest.Server) (*env, *inventory.ObjectHistoryReader) {
	t.Helper()
	e := setup(t, s)
	e.hStructure(t, e.adA)
	u := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, read: 15}.obs()
	g := hGroup(hGUID(2, 1), "Staff", 3001)
	if _, err := e.populate(t, e.adA, hBase, u, g); err != nil {
		t.Fatal(err)
	}
	return e, e.historyReader(t)
}

// Acceptance 6: 120 changes, three pages of at most 50, newest first, no repeat and no gap, including rows that
// share one observed_at (the change id breaks the tie).
func TestListObjectChanges_Paging(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		for i := 1; i <= 120; i++ {
			// Every third row shares its time with the one before it.
			e.addChange(t, e.adA, hGUID(1, 1), i, "edited", hBase.Add(time.Duration(i/3)*time.Minute), []string{"description"}, "", "")
		}
		var seen []string
		var pages int
		req := chReq("users", hGUID(1, 1))
		for {
			got, err := e.listChanges(t, r, e.a, e.scopeNC(e.adA), req)
			if err != nil {
				t.Fatal(err)
			}
			pages++
			if len(got.Items) > 50 {
				t.Fatalf("page of %d", len(got.Items))
			}
			for _, it := range got.Items {
				seen = append(seen, it.Change)
			}
			if !got.More {
				break
			}
			req.After = got.Resume
			if pages > 5 {
				t.Fatal("paging does not end")
			}
		}
		if pages != 3 || len(seen) != 120 {
			t.Fatalf("pages %d, rows %d", pages, len(seen))
		}
		uniq := map[string]bool{}
		for _, c := range seen {
			uniq[c] = true
		}
		if len(uniq) != 120 {
			t.Errorf("%d distinct changes in 120 rows: a repeat or a gap", len(uniq))
		}
	})
}

// Newest first, then the larger change id first for rows that share a time.
func TestListObjectChanges_OrderAndHeader(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		e.addChange(t, e.adA, hGUID(1, 1), 1, "created", hBase, nil, "", "")
		e.addChange(t, e.adA, hGUID(1, 1), 2, "edited", hBase.Add(time.Hour), []string{"title"}, "", "")
		e.addChange(t, e.adA, hGUID(1, 1), 3, "edited", hBase.Add(time.Hour), []string{"mail"}, "", "")
		got, err := e.listChanges(t, r, e.a, e.scopeNC(e.adA), chReq("users", hGUID(1, 1)))
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, it := range got.Items {
			ids = append(ids, it.Change)
		}
		if !slices.Equal(ids, []string{chID(3), chID(2), chID(1)}) {
			t.Errorf("order %v", ids)
		}
		if got.Header.Kind != "user" || got.Header.State != "live" || got.Header.Connection != string(e.adA) || got.Header.DN == "" || got.Ambiguous || got.More {
			t.Errorf("header %+v ambiguous=%v more=%v", got.Header, got.Ambiguous, got.More)
		}
	})
}

// 32a at the row level: an in-scope object shows its changes; an object outside the scope, a missing GUID, an
// empty scope, another tenant and another kind are all the one error, and no change row leaves.
func TestListObjectChanges_ScopeMissEqualsMissing(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		e.addChange(t, e.adA, hGUID(1, 1), 1, "edited", hBase, []string{"title"}, "", "")
		otherOU := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: rpID(string(e.adA)), Root: rpID(hSys)}}})
		excluded := authztest.ReadScope(authz.ScopeGrant{
			Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: rpID(string(e.adA)), Root: rpID(hDom)}},
			Exclude: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: rpID(string(e.adA)), Root: rpID(hOU)}}})
		for name, c := range map[string]struct {
			tid   tenant.ID
			scope authz.ReadScope
			req   inventory.ObjectChangesRequest
		}{
			"out_of_scope": {e.a, otherOU, chReq("users", hGUID(1, 1))},
			"excluded":     {e.a, excluded, chReq("users", hGUID(1, 1))},
			"missing":      {e.a, e.scopeNC(e.adA), chReq("users", hGUID(1, 99))},
			"empty_scope":  {e.a, authz.ReadScope{}, chReq("users", hGUID(1, 1))},
			"wrong_kind":   {e.a, e.scopeNC(e.adA), chReq("groups", hGUID(1, 1))},
			"other_tenant": {e.b, e.scopeNC(e.adA), chReq("users", hGUID(1, 1))},
			"wrong_conn":   {e.a, e.scopeNC(e.adA), inventory.ObjectChangesRequest{Kind: "users", Object: rpID(hGUID(1, 1)), Connection: ptr(rpID(string(e.adB))), Limit: 50}},
		} {
			got, err := e.listChanges(t, r, c.tid, c.scope, c.req)
			if !errors.Is(err, inventory.ErrObjectNotFound) {
				t.Errorf("%s: err = %v, want ErrObjectNotFound", name, err)
			}
			if len(got.Items) != 0 {
				t.Errorf("%s: %d changes leaked", name, len(got.Items))
			}
		}
		for name, sc := range map[string]authz.ReadScope{"nc": e.scopeNC(e.adA), "ou": e.scopeOU(e.adA)} {
			got, err := e.listChanges(t, r, e.a, sc, chReq("users", hGUID(1, 1)))
			if err != nil || len(got.Items) != 1 {
				t.Errorf("%s: %v, %d items", name, err, len(got.Items))
			}
		}
	})
}

// Acceptance 8 (decision 3): an object moved out of the caller's scope hides all its history, including the
// rows written while it was in scope.
func TestListObjectChanges_MovedOutOfScope(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		e.addChange(t, e.adA, hGUID(1, 1), 1, "edited", hBase, []string{"title"}, "", "")
		if got, err := e.listChanges(t, r, e.a, e.scopeOU(e.adA), chReq("users", hGUID(1, 1))); err != nil || len(got.Items) != 1 {
			t.Fatalf("before the move: %v, %d", err, len(got.Items))
		}
		moved := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, read: 15, parent: hSys}.obs()
		if _, err := e.populate(t, e.adA, hBase.Add(time.Hour), moved); err != nil {
			t.Fatal(err)
		}
		got, err := e.listChanges(t, r, e.a, e.scopeOU(e.adA), chReq("users", hGUID(1, 1)))
		if !errors.Is(err, inventory.ErrObjectNotFound) || len(got.Items) != 0 {
			t.Errorf("after the move: err %v, %d items", err, len(got.Items))
		}
	})
}

// An object moved into a caller's scope brings its earlier rows with it, but not the folders they name (D3):
// only a caller who holds the whole naming context in every scope layer sees the DN of a moved or renamed row,
// or finds the row with the filter box by it.
func TestListObjectChanges_HistoricalDNHiddenFromScopedCallers(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		u := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, read: 15}
		away := u
		away.parent = hSys
		if _, err := e.populate(t, e.adA, hBase.Add(time.Hour), away.obs()); err != nil {
			t.Fatal(err)
		}
		if _, err := e.populate(t, e.adA, hBase.Add(2*time.Hour), u.obs()); err != nil {
			t.Fatal(err)
		}
		movedDN := "CN=pexample,OU=HiddenVault,DC=example,DC=test"
		renamedDN := "CN=pexample-old,OU=HiddenVault,DC=example,DC=test"
		e.addChange(t, e.adA, hGUID(1, 1), 1, "moved", hBase.Add(10*time.Minute), nil, movedDN, "")
		e.addChange(t, e.adA, hGUID(1, 1), 2, "renamed", hBase.Add(20*time.Minute), nil, renamedDN, "")

		term := func(k authz.TermKind, c inventory.ConnectionID, root string) authz.ScopeTerm {
			return authz.ScopeTerm{Kind: k, Connection: rpID(string(c)), Root: rpID(root)}
		}
		domain := term(authz.TermNamingContext, e.adA, hDom)
		ou := term(authz.TermSubtree, e.adA, hOU)
		sys := term(authz.TermSubtree, e.adA, hSys)
		wide := authz.ScopeGrant{Include: []authz.ScopeTerm{domain}}
		narrow := authz.ScopeGrant{Include: []authz.ScopeTerm{ou}}
		holed := authz.ScopeGrant{Include: []authz.ScopeTerm{domain}, Exclude: []authz.ScopeTerm{sys}}
		otherDomain := authz.ScopeGrant{Include: []authz.ScopeTerm{term(authz.TermNamingContext, e.adB, hDom)}}

		find, err := store.LikePattern{}.Contains("hiddenvault")
		if err != nil {
			t.Fatal(err)
		}
		read := func(t *testing.T, sc authz.ReadScope, text *store.LikePattern) []reportsql.ObjectHistoryItem {
			t.Helper()
			req := chReq("users", hGUID(1, 1))
			req.Text = text
			got, err := e.listChanges(t, r, e.a, sc, req)
			if err != nil {
				t.Fatal(err)
			}
			return got.Items
		}
		for name, sc := range map[string]authz.ReadScope{
			"ou_grant":              authztest.ReadScope(narrow),
			"domain_with_exclude":   authztest.ReadScope(holed),
			"other_domain_plus_ou":  authztest.ReadScope(otherDomain, narrow),
			"policy_restricted":     authztest.ReadScopeWithPolicy(authz.PolicyLayer{Grants: []authz.ScopeGrant{narrow}}, wide),
			"token_restricted":      authztest.ReadScopeWithToken(authz.TokenLayer{Include: []authz.ScopeTerm{ou}}, wide),
			"token_with_an_exclude": authztest.ReadScopeWithToken(authz.TokenLayer{Include: []authz.ScopeTerm{domain}, Exclude: []authz.ScopeTerm{sys}}, wide),
		} {
			seen := map[string]bool{}
			for _, it := range read(t, sc, nil) {
				seen[it.Change] = true
				if it.DN != "" {
					t.Errorf("%s: %s row shows the DN %q", name, it.Kind, it.DN)
				}
			}
			if !seen[chID(1)] || !seen[chID(2)] {
				t.Errorf("%s: the moved and renamed rows themselves must stay: %v", name, seen)
			}
			if got := read(t, sc, &find); len(got) != 0 {
				t.Errorf("%s: the filter box matched the hidden folder: %d rows", name, len(got))
			}
		}
		for name, sc := range map[string]authz.ReadScope{
			"domain":                  authztest.ReadScope(wide),
			"domain_among_others":     authztest.ReadScope(holed, wide),
			"domain_policy_and_token": authztest.ReadScopeWith([]authz.ScopeGrant{wide}, &authz.TokenLayer{Include: []authz.ScopeTerm{domain}}, &authz.PolicyLayer{Grants: []authz.ScopeGrant{wide}}),
		} {
			by := map[string]string{}
			for _, it := range read(t, sc, nil) {
				by[it.Change] = it.DN
			}
			if by[chID(1)] != movedDN || by[chID(2)] != renamedDN {
				t.Errorf("%s: DNs %q and %q", name, by[chID(1)], by[chID(2)])
			}
			if got := read(t, sc, &find); len(got) != 2 {
				t.Errorf("%s: the filter box found %d rows, want 2", name, len(got))
			}
		}
	})
}

// Acceptance 9: a deleted object still in scope lists its changes ending in deleted; the header says deleted.
func TestListObjectChanges_Deleted(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		e.addChange(t, e.adA, hGUID(1, 1), 1, "edited", hBase, []string{"title"}, "", "")
		e.addChange(t, e.adA, hGUID(1, 1), 2, "deleted", hBase.Add(time.Hour), nil, "", "")
		if err := e.exec(e.a, `UPDATE public.directory_objects SET state = 'deleted' WHERE object_guid = $1::uuid`, hGUID(1, 1)); err != nil {
			t.Fatal(err)
		}
		got, err := e.listChanges(t, r, e.a, e.scopeNC(e.adA), chReq("users", hGUID(1, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if got.Header.State != "deleted" || len(got.Items) != 2 || got.Items[0].Kind != "deleted" {
			t.Errorf("header %+v items %+v", got.Header, got.Items)
		}
		// A deleted object that is out of scope is as missing as a live one.
		if _, err := e.listChanges(t, r, e.a, authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: rpID(string(e.adA)), Root: rpID(hSys)}}}), chReq("users", hGUID(1, 1))); !errors.Is(err, inventory.ErrObjectNotFound) {
			t.Errorf("deleted and out of scope: %v", err)
		}
	})
}

// Acceptance 10, 11, 25 and the unknown kind (23): the actor is the stored principal or nothing; credential rows hold
// names only; a moved row has the one stored DN; a change of kind unknown is listed.
func TestListObjectChanges_RowFields(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		dn := "CN=pexample,OU=Elsewhere,DC=example,DC=test"
		e.addChange(t, e.adA, hGUID(1, 1), 1, "moved", hBase, nil, dn, "")
		e.addChange(t, e.adA, hGUID(1, 1), 2, "credential", hBase.Add(time.Minute), []string{"unicodePwd", "pwdLastSet"}, "CN=should-not-show", "CORP\\operator")
		e.addChange(t, e.adA, hGUID(1, 1), 3, "unknown", hBase.Add(2*time.Minute), []string{"someAttr"}, "", "")
		e.addChange(t, e.adA, hGUID(1, 1), 4, "edited", hBase.Add(3*time.Minute), []string{"title"}, "CN=edited-dn-not-shown", "")
		got, err := e.listChanges(t, r, e.a, e.scopeNC(e.adA), chReq("users", hGUID(1, 1)))
		if err != nil {
			t.Fatal(err)
		}
		by := map[string]reportsql.ObjectHistoryItem{}
		for _, it := range got.Items {
			by[it.Change] = it
		}
		if it := by[chID(1)]; it.DN != dn || it.Principal != "" || it.Kind != "moved" {
			t.Errorf("moved: %+v", it)
		}
		if it := by[chID(2)]; it.Principal != "CORP\\operator" || it.DN != "" || !slices.Equal(it.Attributes, []string{"unicodePwd", "pwdLastSet"}) {
			t.Errorf("credential: %+v", it)
		}
		if it := by[chID(3)]; it.Kind != "unknown" || !slices.Equal(it.Attributes, []string{"someAttr"}) {
			t.Errorf("unknown: %+v", it)
		}
		if it := by[chID(4)]; it.DN != "" {
			t.Errorf("an edited row shows a DN: %+v", it)
		}
	})
}

// The type facet and the filter box narrow the page; both are bound values.
func TestListObjectChanges_Filters(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		e.addChange(t, e.adA, hGUID(1, 1), 1, "edited", hBase, []string{"title"}, "", "")
		e.addChange(t, e.adA, hGUID(1, 1), 2, "edited", hBase.Add(time.Minute), []string{"department"}, "", "")
		e.addChange(t, e.adA, hGUID(1, 1), 3, "moved", hBase.Add(2*time.Minute), nil, "CN=pexample,OU=Sales,DC=example,DC=test", "")
		ids := func(req inventory.ObjectChangesRequest) []string {
			got, err := e.listChanges(t, r, e.a, e.scopeNC(e.adA), req)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, it := range got.Items {
				out = append(out, it.Change)
			}
			return out
		}
		req := chReq("users", hGUID(1, 1))
		req.ChangeKinds = []string{"moved"}
		if got := ids(req); !slices.Equal(got, []string{chID(3)}) {
			t.Errorf("facet: %v", got)
		}
		req = chReq("users", hGUID(1, 1))
		for text, want := range map[string][]string{"DEPART": {chID(2)}, "ou=sales": {chID(3)}, "%": nil, "_itle": nil, "x'; DROP TABLE directory_objects; --": nil} {
			p, err := store.LikePattern{}.Contains(text)
			if err != nil {
				t.Fatal(err)
			}
			req.Text = &p
			if got := ids(req); !slices.Equal(got, want) {
				t.Errorf("filter %q: %v, want %v", text, got, want)
			}
		}
	})
}

// 32c, acceptance 35: a group change with 3 members added, one of them outside the scope, counts 2 in scope and 1
// out, and no member is named (the item has no member field at all).
func TestListObjectChanges_MemberCounts(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		in1 := hUser{guid: hGUID(1, 1), sam: "in1", rid: 2001, read: 15}.obs()
		in2 := hUser{guid: hGUID(1, 2), sam: "in2", rid: 2002, read: 15}.obs()
		out := hUser{guid: hGUID(1, 3), sam: "out", rid: 2003, read: 15, parent: hSys}.obs()
		g := hGroup(hGUID(2, 1), "Staff", 3001)
		if _, err := e.populate(t, e.adA, hBase, in1, in2, out, g); err != nil {
			t.Fatal(err)
		}
		e.addChange(t, e.adA, hGUID(2, 1), 1, "edited", hBase, []string{"member"}, "", "")
		for _, m := range []string{hGUID(1, 1), hGUID(1, 2), hGUID(1, 3)} {
			e.addMemberChange(t, e.adA, 1, hGUID(2, 1), m, "add", hBase)
		}
		e.addMemberChange(t, e.adA, 1, hGUID(2, 1), hGUID(1, 3), "remove", hBase)
		r := e.historyReader(t)
		got, err := e.listChanges(t, r, e.a, e.scopeOU(e.adA), chReq("groups", hGUID(2, 1)))
		if err != nil {
			t.Fatal(err)
		}
		it := got.Items[0]
		if it.MembersAdded != 2 || it.AddedOutOfScope != 1 || it.MembersRemoved != 0 || it.RemovedOutOfScope != 1 {
			t.Errorf("counts %+v", it)
		}
		// With a scope that reaches the member's OU as well the out-of-scope counts fall to zero.
		got, err = e.listChanges(t, r, e.a, e.scopeNC(e.adA), chReq("groups", hGUID(2, 1)))
		if err != nil || got.Items[0].MembersAdded != 3 || got.Items[0].AddedOutOfScope != 0 {
			t.Errorf("wide scope: %v %+v", err, got.Items)
		}
	})
}

// Acceptance 34 and the kind mapping: a GUID live in two connections is ambiguous without connection and the
// newest wins; with connection that row is picked. inetorgperson is a user under /users/.
func TestListObjectChanges_AmbiguousAndKindMapping(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		second := e.conn(t, e.a, connection.KindADForest, connection.TransportLDAPS)
		e.hStructure(t, second)
		u := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, read: 15}.obs()
		if _, err := e.populate(t, second, hBase.Add(time.Hour), u); err != nil {
			t.Fatal(err)
		}
		both := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{
			{Kind: authz.TermNamingContext, Connection: rpID(string(e.adA)), Root: rpID(hDom)}, {Kind: authz.TermNamingContext, Connection: rpID(string(second)), Root: rpID(hDom)}}})
		got, err := e.listChanges(t, r, e.a, both, chReq("users", hGUID(1, 1)))
		if err != nil || !got.Ambiguous || got.Header.Connection != string(second) {
			t.Errorf("without connection: %v ambiguous=%v header=%+v", err, got.Ambiguous, got.Header)
		}
		req := chReq("users", hGUID(1, 1))
		req.Connection = ptr(rpID(string(e.adA)))
		got, err = e.listChanges(t, r, e.a, both, req)
		if err != nil || got.Ambiguous || got.Header.Connection != string(e.adA) {
			t.Errorf("with connection: %v ambiguous=%v header=%+v", err, got.Ambiguous, got.Header)
		}
		// A scope that reaches one connection only is not ambiguous.
		got, err = e.listChanges(t, r, e.a, e.scopeNC(e.adA), chReq("users", hGUID(1, 1)))
		if err != nil || got.Ambiguous {
			t.Errorf("one admitted: %v ambiguous=%v", err, got.Ambiguous)
		}
		iop := hUser{guid: hGUID(1, 5), sam: "iop", rid: 2005, read: 15, kind: inventory.KindInetOrgPerson, class: "inetOrgPerson"}.obs()
		if _, err := e.populate(t, e.adA, hBase, iop); err != nil {
			t.Fatal(err)
		}
		if got, err := e.listChanges(t, r, e.a, e.scopeNC(e.adA), chReq("users", hGUID(1, 5))); err != nil || got.Header.Kind != "inetorgperson" {
			t.Errorf("inetorgperson: %v %+v", err, got.Header)
		}
	})
}

func TestListObjectChanges_RefusesBadRequest(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		bad := chReq("users", hGUID(1, 1))
		bad.Limit = 0
		if _, err := e.listChanges(t, r, e.a, e.scopeNC(e.adA), bad); err == nil || errors.Is(err, inventory.ErrObjectNotFound) {
			t.Errorf("limit 0: %v", err)
		}
		var nilReader *inventory.ObjectHistoryReader
		if _, err := nilReader.ListObjectChanges(context.Background(), nil, e.a, e.scopeNC(e.adA), chReq("users", hGUID(1, 1))); !errors.Is(err, inventory.ErrNotConfigured) {
			t.Errorf("nil reader: %v", err)
		}
	})
}

// Decision 9: no migration. With one object holding thousands of changes among tens of thousands of others,
// the first page reads the per-object index in order and examines about one page of rows, never the whole
// object, and never scans the change table.
func TestListObjectChanges_PlanUsesTheObjectIndex(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, r := historyFixture(t, s)
		if err := e.exec(e.a, `INSERT INTO public.directory_object_changes (tenant_id, connection_id, change_id, object_guid, change_kind, object_kind, attributes_changed, observed_at)
			SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, gen_random_uuid(), $2::uuid, 'edited', 'user', ARRAY['title'], $3::timestamptz + (g || ' seconds')::interval
			FROM generate_series(1, 6000) g`, string(e.adA), hGUID(1, 1), hBase); err != nil {
			t.Fatal(err)
		}
		if err := e.exec(e.a, `INSERT INTO public.directory_object_changes (tenant_id, connection_id, change_id, object_guid, change_kind, object_kind, attributes_changed, observed_at)
			SELECT NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, gen_random_uuid(), $2::uuid, 'edited', 'group', ARRAY['description'], $3::timestamptz + (g || ' seconds')::interval
			FROM generate_series(1, 30000) g`, string(e.adA), hGUID(2, 1), hBase); err != nil {
			t.Fatal(err)
		}
		sql, args, err := r.HistoryStatement(e.scopeNC(e.adA), chReq("users", hGUID(1, 1)))
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
			if _, err := tx.Exec(ctx, `ANALYZE public.directory_object_changes`); err != nil {
				t.Logf("analyze: %v", err)
			}
			rows, err := tx.Query(ctx, "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) "+sql, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var l string
				if err := rows.Scan(&l); err != nil {
					return err
				}
				plan = append(plan, l)
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		text := strings.Join(plan, "\n")
		t.Log("\n" + text)
		if strings.Contains(text, "Seq Scan on directory_object_changes") {
			t.Errorf("the change table is scanned:\n%s", text)
		}
		if !strings.Contains(text, "directory_object_changes_by_object_id") {
			t.Errorf("the per-object index is not used:\n%s", text)
		}
		// The scan of the changes stops near the page: an Index Scan that read the whole object would show rows=6000.
		for _, l := range plan {
			if strings.Contains(l, "directory_object_changes_by_object_id") {
				if m := regexp.MustCompile(`rows=(\d+)`).FindStringSubmatch(l); m != nil {
					if n, _ := strconv.Atoi(m[1]); n > 200 {
						t.Errorf("the index scan read %d rows for a page of 50: %s", n, l)
					}
				}
			}
		}
	})
}
