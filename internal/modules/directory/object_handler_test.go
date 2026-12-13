package directory_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	jsonv2 "encoding/json/v2"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/report"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Handler and service tests of getDirectoryObject (M2a-F4 S2): the authentication edge, the mapping of the
// reader's answers to the contract, the one not-found answer (D2), and that freshness is the object's own (C1).

const (
	objGUID = "3f9c1e52-7a4b-4d0e-9b1a-0c5e8d2a6f10"
	objConn = "0b6f2c9e-18a4-4d73-8e5a-7c3d9f1e2a64"
)

type fakeObjects struct {
	calls int
	got   directory.ObjectCall
	view  directory.ObjectView
	err   error
}

func (f *fakeObjects) Object(_ context.Context, c directory.ObjectCall) (directory.ObjectView, error) {
	f.calls++
	f.got = c
	return f.view, f.err
}

func getObject(t *testing.T, h directory.Handlers, authn apihost.Authenticator, authzr apihost.Authorizer, path string) *httptest.ResponseRecorder {
	t.Helper()
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := apihost.Build(doc, []apihost.TagHandlers{h.Bind()}, pol, apitest.Catalogue(doc), apihost.Ports{Authn: authn, Authz: authzr, Limits: ports{}, StepUp: ports{}})
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/v1"+path, nil)
	r.RemoteAddr = "203.0.113.7:4444"
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	return w
}

func TestGetDirectoryObjectRefusesBeforeTheServiceIsReached(t *testing.T) {
	cases := map[string]struct {
		h      func(*fakeObjects) directory.Handlers
		authn  apihost.Authenticator
		authz  apihost.Authorizer
		status int
		typ    string
	}{
		"unauthenticated":   {func(f *fakeObjects) directory.Handlers { return directory.Handlers{Objects: f} }, failAuthn{}, ports{}, 401, "/problems/unauthenticated"},
		"no directory.read": {func(f *fakeObjects) directory.Handlers { return directory.Handlers{Objects: f} }, ports{}, denyAll{}, 403, "/problems/forbidden"},
		"token principal":   {func(f *fakeObjects) directory.Handlers { return directory.Handlers{Objects: f} }, tokenPorts{}, ports{}, 403, "/problems/forbidden"},
		"no service":        {func(*fakeObjects) directory.Handlers { return directory.Handlers{} }, ports{}, ports{}, 403, "/problems/forbidden"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeObjects{}
			w := getObject(t, c.h(f), c.authn, c.authz, "/directory/objects/users/"+objGUID)
			if w.Code != c.status {
				t.Fatalf("status = %d, body %s", w.Code, w.Body)
			}
			if got := problemType(t, w); !strings.HasSuffix(got, c.typ) {
				t.Errorf("problem type = %q, want ...%s", got, c.typ)
			}
			if f.calls != 0 {
				t.Errorf("service reached %d times", f.calls)
			}
		})
	}
}

// Malformed requests are 400s decided by the request text alone and never reach the service (D2 condition 2).
func TestGetDirectoryObjectMalformedRequestsNeverReachTheService(t *testing.T) {
	for name, path := range map[string]string{
		"bad guid":       "/directory/objects/users/not-a-guid",
		"unknown kind":   "/directory/objects/ous/" + objGUID,
		"bad connection": "/directory/objects/users/" + objGUID + "?connection=nope",
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeObjects{}
			w := getObject(t, directory.Handlers{Objects: f}, ports{}, ports{}, path)
			if w.Code != 400 {
				t.Errorf("status = %d, body %s", w.Code, w.Body)
			}
			if f.calls != 0 {
				t.Error("service reached")
			}
		})
	}
}

// D2: a miss of any cause is one 404 whose body is equal once instance and traceId are removed; never a 403.
func TestGetDirectoryObjectNotFoundIsOneAnswer(t *testing.T) {
	strip := func(w *httptest.ResponseRecorder) map[string]any {
		var m map[string]any
		if err := jsonv2.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "instance")
		delete(m, "traceId")
		return m
	}
	var bodies []map[string]any
	for _, path := range []string{
		"/directory/objects/users/" + objGUID,
		"/directory/objects/groups/" + objGUID,
		"/directory/objects/users/00000000-0000-4000-8000-000000000099?connection=" + objConn,
	} {
		f := &fakeObjects{err: inventory.ErrObjectNotFound}
		w := getObject(t, directory.Handlers{Objects: f}, ports{}, ports{}, path)
		if w.Code != 404 {
			t.Fatalf("%s: status = %d, body %s", path, w.Code, w.Body)
		}
		bodies = append(bodies, strip(w))
		if b := strip(w); strings.Contains(fmt.Sprint(b), objGUID) {
			t.Error("the problem repeats the GUID")
		}
	}
	if !reflect.DeepEqual(bodies[0], bodies[1]) || !reflect.DeepEqual(bodies[0], bodies[2]) {
		t.Errorf("bodies differ: %v", bodies)
	}
	for name, err := range map[string]error{"internal": errors.New("boom"), "not configured": inventory.ErrNotConfigured} {
		w := getObject(t, directory.Handlers{Objects: &fakeObjects{err: err}}, ports{}, ports{}, "/directory/objects/users/"+objGUID)
		if w.Code == 404 || w.Code == 403 || w.Code < 500 {
			t.Errorf("%s: status = %d", name, w.Code)
		}
		if strings.Contains(w.Body.String(), "boom") {
			t.Errorf("%s: error text leaked", name)
		}
	}
}

func TestGetDirectoryObjectMapsTheViewAndPassesTheCall(t *testing.T) {
	yes := true
	synced := time.Date(2026, 12, 9, 9, 11, 4, 0, time.UTC)
	f := &fakeObjects{view: directory.ObjectView{
		Object: inventory.Object{Connection: objConn, Object: objGUID, Kind: "user", State: "live", DisplayName: "Pat Example", Name: "Pat Example",
			DN: "CN=pexample,OU=Staff,DC=corp,DC=example,DC=test", SAMAccountName: "pexample", Title: "Analyst", Enabled: &yes,
			ParentName: "Staff", Ambiguous: true, ObservedAt: synced},
		ConnectionName: "corp.example.test", AsOf: synced, Stale: []string{"corp.example.test"}}}
	w := getObject(t, directory.Handlers{Objects: f}, ports{}, ports{}, "/directory/objects/users/"+objGUID+"?connection="+objConn)
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if f.calls != 1 || f.got.Kind != inventory.ObjectKindUsers || f.got.Object != objGUID || f.got.Connection != objConn || f.got.Tenant.String() != tenantText ||
		f.got.Chain.Requester.ID != "admin" || f.got.Chain.Requester.Kind != authority.Human {
		t.Errorf("call = %+v", f.got)
	}
	var m map[string]any
	if err := jsonv2.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"objectGuid": objGUID, "kind": "user", "state": "live", "displayName": "Pat Example", "samAccountName": "pexample",
		"enabled": true, "parentName": "Staff", "ambiguous": true, "asOf": "2026-12-09T09:11:04Z", "lastSyncedAt": "2026-12-09T09:11:04Z", "title": "Analyst"} {
		if m[k] != want {
			t.Errorf("%s = %v, want %v", k, m[k], want)
		}
	}
	if v, ok := m["locked"]; !ok || v != nil {
		t.Errorf("locked must be present and null when not read: %v %v", v, ok)
	}
	if c, _ := m["connection"].(map[string]any); c["id"] != objConn || c["name"] != "corp.example.test" {
		t.Errorf("connection = %v", m["connection"])
	}
	if s, _ := m["stale"].(map[string]any); s == nil || len(s["connections"].([]any)) != 1 {
		t.Errorf("stale = %v", m["stale"])
	}
	for _, k := range []string{"mail", "manager", "sid", "passwordExpiresAt", "groupScope"} {
		if _, present := m[k]; present {
			t.Errorf("%s sent without a stored value", k)
		}
	}
}

func TestGetDirectoryObjectOmitsStaleAndAmbiguousWhenFalseAndAsOfIsNullBeforeAnySync(t *testing.T) {
	f := &fakeObjects{view: directory.ObjectView{Object: inventory.Object{Connection: objConn, Object: objGUID, Kind: "user", State: "live", Name: "x", DisplayName: "x"}, ConnectionName: "c"}}
	w := getObject(t, directory.Handlers{Objects: f}, ports{}, ports{}, "/directory/objects/users/"+objGUID)
	var m map[string]any
	if err := jsonv2.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if v, ok := m["asOf"]; !ok || v != nil {
		t.Errorf("asOf = %v, %v", v, ok)
	}
	for _, k := range []string{"stale", "ambiguous", "lastSyncedAt"} {
		if _, present := m[k]; present {
			t.Errorf("%s present", k)
		}
	}
}

// ---- the service ------------------------------------------------------------------------------------

type fakeReader struct {
	obj      inventory.Object
	err      error
	gotScope authz.ReadScope
}

func (f *fakeReader) ReadObject(_ context.Context, _ store.Tx, _ tenant.ID, scope authz.ReadScope, _ time.Time, _ inventory.ObjectRequest) (inventory.Object, error) {
	f.gotScope = scope
	return f.obj, f.err
}

type fakeFresh struct {
	asked []inventory.ConnectionID
	res   inventory.FreshnessResult
	err   error
}

func (f *fakeFresh) Freshness(_ context.Context, _ tenant.ID, q inventory.FreshnessQuery) (inventory.FreshnessResult, error) {
	f.asked = q.Connections
	return f.res, f.err
}

type scopeErr struct{}

func (scopeErr) ReadScope(context.Context, tenant.ID, authority.Chain, authz.Permission) (authz.ReadScope, error) {
	return authz.ReadScope{}, errors.New("producer down")
}

func mustGUID(t *testing.T, s string) authz.ObjectID {
	t.Helper()
	id, err := authz.ParseObjectID(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func objectCall() directory.ObjectCall {
	tid, _ := tenantref.TenantFromText(tenantText)
	return directory.ObjectCall{Tenant: tid, Kind: inventory.ObjectKindUsers, Object: objGUID}
}

// C1: freshness is asked for the object's own connection and no other, and the stale names come from that read.
func TestObjectServiceFreshnessIsScopedToTheObject(t *testing.T) {
	rd := &fakeReader{obj: inventory.Object{Connection: objConn, Object: objGUID, Kind: "user", State: "live"}}
	fr := &fakeFresh{res: inventory.FreshnessResult{
		Label: report.Freshness{State: report.FreshnessStale, AsOf: time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC), Stale: []report.StaleNC{{}}},
		Names: map[inventory.ConnectionID]string{inventory.ConnectionID(objConn): "corp.example.test"}}}
	fr.res.Label.Stale[0].Connection = mustGUID(t, objConn)
	svc := directory.ObjectService{DB: fakeTenants{}, Scopes: openScopes{}, Reader: rd, Fresh: fr, Now: time.Now}
	v, err := svc.Object(context.Background(), objectCall())
	if err != nil {
		t.Fatal(err)
	}
	if len(fr.asked) != 1 || string(fr.asked[0]) != objConn {
		t.Errorf("freshness asked for %v, want only the object's connection", fr.asked)
	}
	if v.ConnectionName != "corp.example.test" || len(v.Stale) != 1 || v.Stale[0] != "corp.example.test" || v.AsOf.IsZero() {
		t.Errorf("view = %+v", v)
	}
}

// A miss or a broken producer stops before any freshness read, and a broken producer is never a not-found.
func TestObjectServiceStopsOnMissAndOnScopeFailure(t *testing.T) {
	fr := &fakeFresh{}
	svc := directory.ObjectService{DB: fakeTenants{}, Scopes: openScopes{}, Reader: &fakeReader{err: inventory.ErrObjectNotFound},
		History: &fakeChanges{err: inventory.ErrObjectNotFound}, Fresh: fr, Now: time.Now}
	if _, err := svc.Object(context.Background(), objectCall()); !errors.Is(err, inventory.ErrObjectNotFound) {
		t.Errorf("miss: %v", err)
	}
	svc = directory.ObjectService{DB: fakeTenants{}, Scopes: scopeErr{}, Reader: &fakeReader{}, Fresh: fr, Now: time.Now}
	if _, err := svc.Object(context.Background(), objectCall()); err == nil || errors.Is(err, inventory.ErrObjectNotFound) {
		t.Errorf("producer failure: %v", err)
	}
	if fr.asked != nil {
		t.Error("freshness read after a miss")
	}
}

// T-2468 AC3: a deleted object is in no live dataset; it is answered from its history header, and only when
// that header says deleted. A live object the dataset leaves out stays not found.
func TestObjectServiceFallsBackToHistoryForADeletedObject(t *testing.T) {
	miss := &fakeReader{err: inventory.ErrObjectNotFound}
	header := inventory.ObjectHeader{Connection: objConn, Object: objGUID, Kind: "inetorgperson", State: "deleted", Name: "Pat\nDEL:" + objGUID, DN: "CN=Pat,DC=x"}
	fr := &fakeFresh{}
	svc := directory.ObjectService{DB: fakeTenants{}, Scopes: openScopes{}, Reader: miss, History: &fakeChanges{res: inventory.ObjectChanges{Header: header}}, Fresh: fr, Now: time.Now}
	v, err := svc.Object(context.Background(), objectCall())
	if err != nil {
		t.Fatal(err)
	}
	if o := v.Object; o.State != "deleted" || o.Kind != "user" || o.DisplayName != "Pat" || o.DN != "CN=Pat,DC=x" || o.Enabled != nil {
		t.Errorf("object = %+v", o)
	}
	// The tombstone suffix is stripped in its DN-escaped form too.
	header.Name = `Pat\0ADEL:` + objGUID
	svc.History = &fakeChanges{res: inventory.ObjectChanges{Header: header}}
	if v, err := svc.Object(context.Background(), objectCall()); err != nil || v.Object.Name != "Pat" {
		t.Errorf("escaped tombstone name = %q, %v", v.Object.Name, err)
	}
	header.State = "live"
	svc.History = &fakeChanges{res: inventory.ObjectChanges{Header: header}}
	if _, err := svc.Object(context.Background(), objectCall()); !errors.Is(err, inventory.ErrObjectNotFound) {
		t.Errorf("live header: %v", err)
	}
}
