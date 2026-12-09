package directory_test

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	jsonv2 "encoding/json/v2"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/modules/directory"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// M2a-F4 S3: the history read. The handler's edge, the mapping of the reader's answers to the contract, the
// signed cursor and the one not-found answer.

type fakeHistory struct {
	calls int
	got   directory.HistoryCall
	view  directory.HistoryView
	err   error
}

func (f *fakeHistory) History(_ context.Context, c directory.HistoryCall) (directory.HistoryView, error) {
	f.calls++
	f.got = c
	return f.view, f.err
}

func histPath(q string) string { return "/directory/objects/users/" + objGUID + "/history" + q }

func TestListDirectoryObjectHistoryRefusesBeforeTheServiceIsReached(t *testing.T) {
	cases := map[string]struct {
		h      func(*fakeHistory) directory.Handlers
		authn  apihost.Authenticator
		authz  apihost.Authorizer
		status int
	}{
		"unauthenticated":   {func(f *fakeHistory) directory.Handlers { return directory.Handlers{History: f} }, failAuthn{}, ports{}, 401},
		"no directory.read": {func(f *fakeHistory) directory.Handlers { return directory.Handlers{History: f} }, ports{}, denyAll{}, 403},
		"token principal":   {func(f *fakeHistory) directory.Handlers { return directory.Handlers{History: f} }, tokenPorts{}, ports{}, 403},
		"no service":        {func(*fakeHistory) directory.Handlers { return directory.Handlers{} }, ports{}, ports{}, 403},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeHistory{}
			w := getObject(t, c.h(f), c.authn, c.authz, histPath(""))
			if w.Code != c.status || f.calls != 0 {
				t.Fatalf("status = %d (want %d), service calls %d, body %s", w.Code, c.status, f.calls, w.Body)
			}
		})
	}
}

// Request text alone decides these 400s; the service is never reached.
func TestListDirectoryObjectHistoryMalformedRequests(t *testing.T) {
	for name, path := range map[string]string{
		"bad guid":       "/directory/objects/users/nope/history",
		"unknown kind":   "/directory/objects/ous/" + objGUID + "/history",
		"bad connection": histPath("?connection=nope"),
		"limit zero":     histPath("?limit=0"),
		"limit too big":  histPath("?limit=101"),
		"limit text":     histPath("?limit=x"),
		"q too long":     histPath("?q=" + strings.Repeat("a", 257)),
		"cursor long":    histPath("?cursor=" + strings.Repeat("a", 513)),
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeHistory{}
			w := getObject(t, directory.Handlers{History: f}, ports{}, ports{}, path)
			if w.Code != 400 || f.calls != 0 {
				t.Errorf("status = %d, calls %d, body %s", w.Code, f.calls, w.Body)
			}
		})
	}
}

func errorsOf(t *testing.T, w *httptest.ResponseRecorder) []map[string]any {
	t.Helper()
	var m struct {
		Errors []map[string]any `json:"errors"`
	}
	if err := jsonv2.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	return m.Errors
}

func TestListDirectoryObjectHistoryMapsServiceErrors(t *testing.T) {
	for name, c := range map[string]struct {
		err    error
		status int
		code   string
	}{
		"not found":      {inventory.ErrObjectNotFound, 404, ""},
		"cursor":         {directory.ErrHistoryCursorInvalid, 400, "cursor_invalid"},
		"kind":           {directory.ErrHistoryKindInvalid, 400, "kind_invalid"},
		"text":           {directory.ErrHistoryTextInvalid, 400, "q_invalid"},
		"unavailable":    {errors.New("boom"), 503, ""},
		"not configured": {inventory.ErrNotConfigured, 503, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := getObject(t, directory.Handlers{History: &fakeHistory{err: c.err}}, ports{}, ports{}, histPath("?cursor=x&changeKind=bogus"))
			if w.Code != c.status {
				t.Fatalf("status = %d, body %s", w.Code, w.Body)
			}
			if strings.Contains(w.Body.String(), "boom") {
				t.Error("error text leaked")
			}
			if c.code != "" {
				es := errorsOf(t, w)
				if len(es) != 1 || es[0]["code"] != c.code {
					t.Errorf("errors = %v", es)
				}
			}
		})
	}
}

func TestListDirectoryObjectHistoryMapsTheViewAndPassesTheCall(t *testing.T) {
	at := time.Date(2026, 12, 8, 7, 30, 0, 0, time.UTC)
	since := time.Date(2026, 10, 2, 8, 0, 0, 0, time.UTC)
	f := &fakeHistory{view: directory.HistoryView{
		Changes: inventory.ObjectChanges{
			Header:    inventory.ObjectHeader{Connection: objConn, Object: objGUID, Kind: "user", State: "deleted", Name: "Pat Example", DN: "CN=Pat,OU=S,DC=x"},
			Ambiguous: true,
			Items: []inventory.ObjectChange{
				{Change: "6d0a4c1e-52b7-4f93-8a2e-9b1c3d5e7f01", Kind: "moved", ObservedAt: at, DN: "CN=Pat,OU=New,DC=x", Attributes: []string{"distinguishedName"}},
				{Change: "6d0a4c1e-52b7-4f93-8a2e-9b1c3d5e7f02", Kind: "credential", ObservedAt: at, Principal: "CORP\\operator", Attributes: []string{"unicodePwd"}},
				{Change: "6d0a4c1e-52b7-4f93-8a2e-9b1c3d5e7f03", Kind: "edited", ObservedAt: at, MembersAdded: 2, AddedOutOfScope: 1},
			}},
		NextCursor: "opaque", Since: since}}
	w := getObject(t, directory.Handlers{History: f}, ports{}, ports{}, histPath("?connection="+objConn+"&limit=20&changeKind=moved&changeKind=edited&q=title&cursor=abc"))
	if w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	g := f.got
	if f.calls != 1 || g.Kind != "users" || g.Object != objGUID || g.Connection != objConn || g.Limit != 20 || g.Text != "title" || g.Cursor != "abc" ||
		len(g.ChangeKinds) != 2 || g.Tenant.String() != tenantText || g.Chain.Requester.Kind != authority.Human {
		t.Errorf("call = %+v", g)
	}
	var m map[string]any
	if err := jsonv2.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["ambiguous"] != true || m["nextCursor"] != "opaque" {
		t.Errorf("ambiguous %v, nextCursor %v", m["ambiguous"], m["nextCursor"])
	}
	if o, _ := m["object"].(map[string]any); o["state"] != "deleted" || o["kind"] != "user" || o["name"] != "Pat Example" {
		t.Errorf("object = %v", m["object"])
	}
	if r, _ := m["retention"].(map[string]any); r["policy"] != "sinceFirstSync" || r["since"] != "2026-10-02T08:00:00Z" {
		t.Errorf("retention = %v", m["retention"])
	}
	items, _ := m["items"].([]any)
	if len(items) != 3 {
		t.Fatalf("items = %v", m["items"])
	}
	moved, cred, edited := items[0].(map[string]any), items[1].(map[string]any), items[2].(map[string]any)
	if moved["dn"] != "CN=Pat,OU=New,DC=x" || moved["source"] != "change" || moved["observedAt"] != "2026-12-08T07:30:00Z" {
		t.Errorf("moved = %v", moved)
	}
	if a, _ := moved["actor"].(map[string]any); a["kind"] != "notRecorded" || a["principal"] != nil {
		t.Errorf("native actor = %v", moved["actor"])
	}
	if a, _ := cred["actor"].(map[string]any); a["kind"] != "activediq" || a["principal"] != "CORP\\operator" {
		t.Errorf("linked actor = %v", cred["actor"])
	}
	if v, ok := cred["dn"]; !ok || v != nil {
		t.Errorf("a non-moved row must carry dn null, got %v (present %v)", v, ok)
	}
	if edited["membersAdded"] != float64(2) || edited["membersAddedOutOfScope"] != float64(1) || edited["membersRemoved"] != float64(0) {
		t.Errorf("member counts = %v", edited)
	}
	if attrs, _ := cred["attributesChanged"].([]any); len(attrs) != 1 || attrs[0] != "unicodePwd" {
		t.Errorf("attributes = %v", cred["attributesChanged"])
	}
}

func TestListDirectoryObjectHistoryEmptyPageHasEmptyListsAndNullCursor(t *testing.T) {
	f := &fakeHistory{view: directory.HistoryView{Changes: inventory.ObjectChanges{Header: inventory.ObjectHeader{Connection: objConn, Object: objGUID, Kind: "user", State: "live", Name: "x"}}}}
	w := getObject(t, directory.Handlers{History: f}, ports{}, ports{}, histPath(""))
	var m map[string]any
	if err := jsonv2.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if items, ok := m["items"].([]any); !ok || len(items) != 0 {
		t.Errorf("items = %v", m["items"])
	}
	if v, ok := m["nextCursor"]; !ok || v != nil {
		t.Errorf("nextCursor = %v, %v", v, ok)
	}
	if _, ok := m["ambiguous"]; ok {
		t.Error("ambiguous present")
	}
	if r, _ := m["retention"].(map[string]any); r["since"] != nil || r["policy"] != "sinceFirstSync" {
		t.Errorf("retention = %v", m["retention"])
	}
	if f.got.Limit != 50 {
		t.Errorf("default limit = %d, want 50", f.got.Limit)
	}
}

// ---- the service ------------------------------------------------------------------------------------

type fakeChanges struct {
	calls int
	got   inventory.ObjectChangesRequest
	res   inventory.ObjectChanges
	err   error
}

func (f *fakeChanges) ListObjectChanges(_ context.Context, _ store.Tx, _ tenant.ID, _ authz.ReadScope, req inventory.ObjectChangesRequest) (inventory.ObjectChanges, error) {
	f.calls++
	f.got = req
	return f.res, f.err
}

type fixedKey struct{ err error }

func (k fixedKey) CursorKey(context.Context, tenant.ID) ([]byte, error) {
	return cursorKey, k.err
}

func histCall() directory.HistoryCall {
	tid, _ := tenantref.TenantFromText(tenantText)
	return directory.HistoryCall{Tenant: tid, Kind: inventory.ObjectKindUsers, Object: objGUID, Limit: 50}
}

func more() inventory.ObjectChanges {
	return inventory.ObjectChanges{Header: inventory.ObjectHeader{Connection: objConn, Object: objGUID}, More: true,
		Items:  []inventory.ObjectChange{{Change: "cccccccc-0000-4000-8000-000000000001", ObservedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}},
		Resume: &inventory.ObjectChangesAfter{ObservedAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), Change: "cccccccc-0000-4000-8000-000000000001"}}
}

// Acceptance 7: a cursor minted for one scope does not verify for another, and nothing is read.
func TestHistoryServiceCursorIsBoundToTheScope(t *testing.T) {
	rd := &fakeChanges{res: more()}
	svc := directory.HistoryService{DB: fakeTenants{}, Scopes: openScopes{}, Reader: rd, Cursors: fixedKey{}}
	first, err := svc.History(context.Background(), histCall())
	if err != nil || first.NextCursor == "" {
		t.Fatalf("first page: %v %+v", err, first)
	}
	next := histCall()
	next.Cursor = first.NextCursor
	rd.res = inventory.ObjectChanges{Header: more().Header}
	if _, err := svc.History(context.Background(), next); err != nil {
		t.Fatalf("same scope: %v", err)
	}
	if rd.got.After == nil || rd.got.After.Change != "cccccccc-0000-4000-8000-000000000001" {
		t.Errorf("the reader was not given the cursor's position: %+v", rd.got.After)
	}
	before := rd.calls
	narrow := directory.HistoryService{DB: fakeTenants{}, Reader: rd, Cursors: fixedKey{},
		Scopes: fixedScope{authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: authz.ObjectID{15: 1}, Root: authz.ObjectID{15: 7}}}})}}
	if _, err := narrow.History(context.Background(), next); !errors.Is(err, directory.ErrHistoryCursorInvalid) {
		t.Errorf("another scope: %v", err)
	}
	other := next
	other.Object = "00000000-0000-4000-8000-000000000099"
	if _, err := svc.History(context.Background(), other); !errors.Is(err, directory.ErrHistoryCursorInvalid) {
		t.Errorf("another object: %v", err)
	}
	if rd.calls != before {
		t.Errorf("a refused cursor read %d times", rd.calls-before)
	}
}

type fixedScope struct{ s authz.ReadScope }

func (f fixedScope) ReadScope(context.Context, tenant.ID, authority.Chain, authz.Permission) (authz.ReadScope, error) {
	return f.s, nil
}

func TestHistoryServiceValidatesBeforeReading(t *testing.T) {
	rd := &fakeChanges{}
	svc := directory.HistoryService{DB: fakeTenants{}, Scopes: openScopes{}, Reader: rd, Cursors: fixedKey{}}
	bad := histCall()
	bad.ChangeKinds = []string{"edited", "x' OR '1'='1"}
	if _, err := svc.History(context.Background(), bad); !errors.Is(err, directory.ErrHistoryKindInvalid) {
		t.Errorf("kind: %v", err)
	}
	bad = histCall()
	bad.Text = "a\x00b"
	if _, err := svc.History(context.Background(), bad); !errors.Is(err, directory.ErrHistoryTextInvalid) {
		t.Errorf("text: %v", err)
	}
	bad = histCall()
	bad.Object = "not-a-guid"
	if _, err := svc.History(context.Background(), bad); !errors.Is(err, inventory.ErrObjectNotFound) {
		t.Errorf("guid: %v", err)
	}
	bad = histCall()
	bad.Cursor = "garbage"
	if _, err := svc.History(context.Background(), bad); !errors.Is(err, directory.ErrHistoryCursorInvalid) {
		t.Errorf("cursor: %v", err)
	}
	svc.Scopes = scopeErr{}
	if _, err := svc.History(context.Background(), histCall()); err == nil || errors.Is(err, inventory.ErrObjectNotFound) {
		t.Errorf("producer failure: %v", err)
	}
	if rd.calls != 0 {
		t.Errorf("the reader was reached %d times", rd.calls)
	}
	// A key that cannot be read is an error, never a verdict on the cursor.
	svc = directory.HistoryService{DB: fakeTenants{}, Scopes: openScopes{}, Reader: &fakeChanges{res: more()}, Cursors: fixedKey{err: errors.New("no key")}}
	if _, err := svc.History(context.Background(), histCall()); err == nil || errors.Is(err, directory.ErrHistoryCursorInvalid) {
		t.Errorf("key failure: %v", err)
	}
}
