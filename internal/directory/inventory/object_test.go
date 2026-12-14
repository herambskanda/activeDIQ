package inventory_test

import (
	"context"
	"errors"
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

// M2a-F4 S2: the object read behind the object page. It runs the per-kind datasets through reportsql.Compile, so
// the scope is the one renderer's (D1), and every miss is one error (D2).

func (e *env) objectReader(t *testing.T) *inventory.ObjectReader {
	t.Helper()
	var r *inventory.ObjectReader
	if err := e.tx(t, e.a, func(ctx context.Context, tx store.Tx) error {
		sc, err := reportsql.CatalogSchema(ctx, tx)
		if err != nil {
			return err
		}
		r, err = inventory.NewObjectReader(sc)
		return err
	}); err != nil {
		t.Fatalf("object reader: %v", err)
	}
	return r
}

func (e *env) readObject(t *testing.T, r *inventory.ObjectReader, tid tenant.ID, scope authz.ReadScope, req inventory.ObjectRequest) (inventory.Object, error) {
	t.Helper()
	var o inventory.Object
	err := e.tx(t, tid, func(ctx context.Context, tx store.Tx) (err error) {
		o, err = r.ReadObject(ctx, tx, tid, scope, time.Date(2026, 5, 2, 0, 0, 0, 0, time.UTC), req)
		return
	})
	return o, err
}

func objReq(kind, guid string) inventory.ObjectRequest {
	return inventory.ObjectRequest{Kind: kind, Object: rpID(guid)}
}

// A user in scope: the kind fields come from the stored row, never invented. Locked is unknown (nil) when the
// sync did not read the lockout input.
func TestReadObject_InScope(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		u := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, uac: i64(uacNormal), read: 15}.obs()
		en := true
		u.Enabled = &en
		u.DisplayName = "Pat Example"
		u.UPN = "pexample@example.test"
		u.Attributes = map[string]any{"mail": "pat@example.test", "title": "Analyst", "department": "Finance"}
		if _, err := e.populate(t, e.adA, hBase, u); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		got, err := e.readObject(t, r, e.a, e.scopeOU(e.adA), objReq("users", hGUID(1, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if got.Object != hGUID(1, 1) || got.Connection != string(e.adA) || got.Kind != "user" || got.State != "live" {
			t.Errorf("identity = %+v", got)
		}
		if got.SID != "S-1-5-21-1-2-3-2001" {
			t.Errorf("sid = %q", got.SID)
		}
		if got.DisplayName != "Pat Example" || got.SAMAccountName != "pexample" || got.UPN != "pexample@example.test" ||
			got.Mail != "pat@example.test" || got.Title != "Analyst" || got.Department != "Finance" ||
			got.DN != "CN=pexample,OU=People,DC=example,DC=test" {
			t.Errorf("fields = %+v", got)
		}
		if got.Enabled == nil || !*got.Enabled {
			t.Errorf("enabled = %v", got.Enabled)
		}
		if got.Ambiguous {
			t.Error("ambiguous without a second connection")
		}
		if got.ParentName != "People" {
			t.Errorf("parent = %q", got.ParentName)
		}
	})
}

// Out of scope, missing, another tenant, an empty scope and the wrong URL kind are one error (D2).
func TestReadObject_ScopeMissEqualsMissing(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		u := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, read: 15}.obs()
		g := hGroup(hGUID(2, 1), "Staff", 3001)
		if _, err := e.populate(t, e.adA, hBase, u, g); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		otherOU := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: rpID(string(e.adA)), Root: rpID(hSys)}}})
		for name, c := range map[string]struct {
			tid   tenant.ID
			scope authz.ReadScope
			req   inventory.ObjectRequest
		}{
			"out_of_scope": {e.a, otherOU, objReq("users", hGUID(1, 1))},
			"missing":      {e.a, e.scopeNC(e.adA), objReq("users", hGUID(1, 99))},
			"empty_scope":  {e.a, authz.ReadScope{}, objReq("users", hGUID(1, 1))},
			"wrong_kind":   {e.a, e.scopeNC(e.adA), objReq("users", hGUID(2, 1))},
			"other_tenant": {e.b, e.scopeNC(e.adA), objReq("users", hGUID(1, 1))},
			"computer_url": {e.a, e.scopeNC(e.adA), objReq("computers", hGUID(1, 1))},
			"wrong_conn":   {e.a, e.scopeNC(e.adA), inventory.ObjectRequest{Kind: "users", Object: rpID(hGUID(1, 1)), Connection: ptr(rpID(string(e.adB)))}},
		} {
			_, err := e.readObject(t, r, c.tid, c.scope, c.req)
			if !errors.Is(err, inventory.ErrObjectNotFound) {
				t.Errorf("%s: err = %v, want ErrObjectNotFound", name, err)
			}
		}
		// The same objects are found under the right kind and scope.
		if _, err := e.readObject(t, r, e.a, e.scopeNC(e.adA), objReq("groups", hGUID(2, 1))); err != nil {
			t.Errorf("group read: %v", err)
		}
	})
}

// users in the URL covers user and inetorgperson (D7).
func TestReadObject_KindMapping(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		iop := hUser{guid: hGUID(1, 2), sam: "iop", rid: 2002, read: 15, kind: inventory.KindInetOrgPerson, class: "inetOrgPerson"}.obs()
		cmp := hUser{guid: hGUID(3, 1), sam: "web01$", rid: 2003, read: 15, kind: inventory.KindComputer, class: "computer"}.obs()
		if _, err := e.populate(t, e.adA, hBase, iop, cmp); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		if o, err := e.readObject(t, r, e.a, e.scopeNC(e.adA), objReq("users", hGUID(1, 2))); err != nil || o.Kind != "user" {
			t.Errorf("inetorgperson under users: %+v, %v", o, err)
		}
		if o, err := e.readObject(t, r, e.a, e.scopeNC(e.adA), objReq("computers", hGUID(3, 1))); err != nil || o.Kind != "computer" {
			t.Errorf("computer under computers: %+v, %v", o, err)
		}
		if _, err := e.readObject(t, r, e.a, e.scopeNC(e.adA), objReq("groups", hGUID(3, 1))); !errors.Is(err, inventory.ErrObjectNotFound) {
			t.Errorf("computer under groups: %v", err)
		}
		if _, err := e.readObject(t, r, e.a, e.scopeNC(e.adA), objReq("bogus", hGUID(3, 1))); !errors.Is(err, inventory.ErrObjectNotFound) {
			t.Errorf("unknown kind: %v", err)
		}
	})
}

// A GUID live in two admitted connections: the newest row and ambiguous; with a connection, that row and no flag (D7).
func TestReadObject_Ambiguous(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		c2 := e.conn(t, e.a, connection.KindADForest, connection.TransportLDAPS)
		e.hStructure(t, e.adA)
		e.hStructure(t, c2)
		u := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, read: 15}.obs()
		if _, err := e.populate(t, e.adA, hBase, u); err != nil {
			t.Fatal(err)
		}
		u2 := u
		u2.DisplayName = "Newer copy"
		if _, err := e.populate(t, c2, hBase.Add(time.Hour), u2); err != nil {
			t.Fatal(err)
		}
		both := authztest.ReadScope(
			authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: rpID(string(e.adA)), Root: rpID(hDom)}}},
			authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermNamingContext, Connection: rpID(string(c2)), Root: rpID(hDom)}}})
		r := e.objectReader(t)
		got, err := e.readObject(t, r, e.a, both, objReq("users", hGUID(1, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if !got.Ambiguous || got.Connection != string(c2) || got.DisplayName != "Newer copy" {
			t.Errorf("without connection: %+v", got)
		}
		req := objReq("users", hGUID(1, 1))
		req.Connection = ptr(rpID(string(e.adA)))
		got, err = e.readObject(t, r, e.a, both, req)
		if err != nil || got.Ambiguous || got.Connection != string(e.adA) {
			t.Errorf("with connection: %+v, %v", got, err)
		}
		// Ambiguity counts admitted rows only: a scope that reaches one connection is not ambiguous.
		got, err = e.readObject(t, r, e.a, e.scopeNC(e.adA), objReq("users", hGUID(1, 1)))
		if err != nil || got.Ambiguous || got.Connection != string(e.adA) {
			t.Errorf("one admitted: %+v, %v", got, err)
		}
	})
}

// C2: the container's name comes from the object's own row through the masked path, so a scope that reaches the
// object but not its container (a subtree rooted at the object itself) never learns the container's name.
func TestReadObject_ParentNameNotFromHiddenParent(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		u := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, read: 15}.obs()
		if _, err := e.populate(t, e.adA, hBase, u); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		own := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: rpID(string(e.adA)), Root: rpID(hGUID(1, 1))}}})
		got, err := e.readObject(t, r, e.a, own, objReq("users", hGUID(1, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if got.ParentName != "" {
			t.Errorf("parent name %q leaked to a scope that does not reach the container", got.ParentName)
		}
		inScope, err := e.readObject(t, r, e.a, e.scopeOU(e.adA), objReq("users", hGUID(1, 1)))
		if err != nil || inScope.ParentName != "People" {
			t.Errorf("in scope: %q, %v", inScope.ParentName, err)
		}
	})
}

// S2 review minor: a manager or container whose real name starts with "(" is still shown to a scope that reaches
// it; the page decides "masked" from an explicit flag of the dataset, never from the first character of the name.
func TestReadObject_NameStartingWithParenthesisIsNotMasked(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		legacy := hGUID(7, 2)
		ou := inventory.Observation{Object: inventory.GUID(legacy), NC: inventory.GUID(hDom), Kind: inventory.KindOU, Class: "organizationalUnit", State: inventory.ObjLive,
			Parent: inventory.GUID(hOU), RDN: "OU=(Legacy)", DN: "OU=(Legacy),OU=People,DC=example,DC=test", Ancestry: []inventory.GUID{inventory.GUID(hOU), inventory.GUID(hDom)}}
		boss := hUser{guid: hGUID(1, 10), sam: "boss", rid: 1200, read: 15}.obs()
		boss.DisplayName = "(Acme) Lead"
		boss.DN = "CN=boss,OU=People,DC=example,DC=test"
		u := hUser{guid: hGUID(1, 1), sam: "pexample", rid: 2001, read: 15, parent: legacy}.obs()
		u.Ancestry = []inventory.GUID{inventory.GUID(legacy), inventory.GUID(hOU), inventory.GUID(hDom)}
		u.DN = "CN=pexample,OU=(Legacy),OU=People,DC=example,DC=test"
		u.Attributes = map[string]any{"manager": "CN=boss,OU=People,DC=example,DC=test"}
		hidden := hUser{guid: hGUID(1, 2), sam: "hid", rid: 2002, read: 15, parent: hDom}.obs()
		hidden.Ancestry = []inventory.GUID{inventory.GUID(hDom)}
		hidden.DN = "CN=hid,DC=example,DC=test"
		hidden.DisplayName = "(Hidden) Boss"
		v := hUser{guid: hGUID(1, 3), sam: "victim", rid: 2003, read: 15}.obs()
		v.Attributes = map[string]any{"manager": "CN=hid,DC=example,DC=test"}
		if _, err := e.populate(t, e.adA, hBase, ou, boss, hidden, u, v); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		got, err := e.readObject(t, r, e.a, e.scopeOU(e.adA), objReq("users", hGUID(1, 1)))
		if err != nil {
			t.Fatal(err)
		}
		if got.Manager != "(Acme) Lead" || got.ParentName != "(Legacy)" {
			t.Errorf("a real name starting with ( was dropped: manager %q, parent %q", got.Manager, got.ParentName)
		}
		// A manager outside the scope stays hidden whatever its name starts with.
		masked, err := e.readObject(t, r, e.a, e.scopeOU(e.adA), objReq("users", hGUID(1, 3)))
		if err != nil || masked.Manager != "" {
			t.Errorf("out-of-scope manager shown: %q, %v", masked.Manager, err)
		}
	})
}

// Plan section 4: computers serves the stored kind computer only. The computers report dataset also holds gMSAs;
// the object read refuses them like the history does, so no page opens with a History tab that answers 404.
func TestReadObject_GMSAIsNotFound(t *testing.T) {
	eachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.hStructure(t, e.adA)
		gmsa := hUser{guid: hGUID(3, 2), sam: "svc01$", rid: 2004, read: 15, kind: inventory.KindGMSA, class: "msDS-GroupManagedServiceAccount"}.obs()
		if _, err := e.populate(t, e.adA, hBase, gmsa); err != nil {
			t.Fatal(err)
		}
		r := e.objectReader(t)
		for _, kind := range []string{"computers", "users"} {
			if _, err := e.readObject(t, r, e.a, e.scopeNC(e.adA), objReq(kind, hGUID(3, 2))); !errors.Is(err, inventory.ErrObjectNotFound) {
				t.Errorf("gmsa under %s: err = %v, want ErrObjectNotFound", kind, err)
			}
		}
	})
}
