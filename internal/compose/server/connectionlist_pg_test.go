package server

// listConnections over HTTP with the real authorizer: drafts and verifying connections are listed to a
// holder of connections.read only, in their own tenant, with no credential field, paged by cursor.

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// listPorts: the stub session of sumPorts, authorised by the real authorizer.
type listPorts struct {
	sumPorts
	consoleAuthz
}

func (p listPorts) Allow(ctx context.Context, who apihost.Principal, perm, scope string) (bool, error) {
	return p.consoleAuthz.Allow(ctx, who, perm, scope)
}

func TestConnectionListOverHTTPWithRealAuthorizer(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		e := newGrantEnv(t, s, nil)
		c, _, err := bootModules(ctx, platform.Deps{DB: e.db, Audit: nopSink{}, Jobs: jobs.NewRegistry(), ReadScopes: &rbac.LateReadScopes{}},
			capability.NewSet(capability.DirectoryAD), directory.Services{Connection: e.reg, Credentials: anyRefs{}}, owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		cat := permissionCatalogue(c)
		if err := registerScopeClasses(c, cat); err != nil {
			t.Fatal(err)
		}
		az, err := rbacAuthorizer(e.db, rootFacts{})
		if err != nil {
			t.Fatal(err)
		}
		doc, err := apihost.LoadDocument()
		if err != nil {
			t.Fatal(err)
		}
		pol, err := apihost.LoadPolicy()
		if err != nil {
			t.Fatal(err)
		}
		get := func(who, tid string, q url.Values) *httptest.ResponseRecorder {
			ports := listPorts{sumPorts{apihost.Principal{ID: who, Tenant: tid, Kind: apihost.KindSession, SessionID: "sess"}}, consoleAuthz{az, cat}}
			srv, err := apihost.Build(doc, connectionTags(c.API()), pol, bootedCatalogue(),
				apihost.Ports{Authn: ports, Authz: ports, Limits: ports, StepUp: ports})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/api/v1/connections?"+q.Encode(), nil)
			r.RemoteAddr = "203.0.113.7:4444"
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, r)
			return w
		}

		second, err := e.reg.Create(ctx, e.ten, connection.New{Kind: connection.KindADForest, DisplayName: "second", CredentialID: e.conn.CredentialID, Transport: connection.TransportLDAPS})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.reg.Transition(ctx, e.ten, second.ID, connection.StateDraft, connection.StateVerifying); err != nil {
			t.Fatal(err)
		}

		foreign := tenanttest.Seed(t, e.d.ExecOwner, "B")
		if _, err := e.reg.Create(ctx, foreign, connection.New{Kind: connection.KindEntraTenant, DisplayName: "theirs", CredentialID: e.conn.CredentialID}); err != nil {
			t.Fatal(err)
		}

		var names, states []string
		q := url.Values{"limit": {"1"}}
		for pages := 0; ; pages++ {
			w := get(e.owner, e.ten.String(), q)
			var body struct {
				Items []map[string]any `json:"items"`
				Page  struct {
					Next *string `json:"nextCursor"`
				} `json:"page"`
			}
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Items) != 1 || pages > 1 {
				t.Fatalf("page %d: %d %s", pages, w.Code, w.Body)
			}
			for k := range body.Items[0] {
				if !slices.Contains([]string{"id", "kind", "displayName", "state", "createdAt"}, k) {
					t.Fatalf("unexpected field %q in %s", k, w.Body)
				}
			}
			names, states = append(names, body.Items[0]["displayName"].(string)), append(states, body.Items[0]["state"].(string))
			if body.Page.Next == nil {
				break
			}
			q.Set("cursor", *body.Page.Next)
		}
		if !slices.Equal(names, []string{"ad", "second"}) || !slices.Equal(states, []string{"draft", "verifying"}) {
			t.Fatalf("listed %v %v", names, states)
		}

		if w := get(e.owner, e.ten.String(), url.Values{"cursor": {"bm90LWEtY3Vyc29y"}}); w.Code != 400 {
			t.Fatalf("bad cursor: %d %s", w.Code, w.Body)
		}
		if w := get(e.other, e.ten.String(), nil); w.Code != 403 {
			t.Fatalf("without connections.read: %d %s", w.Code, w.Body)
		}
		// Another tenant's draft is not in this tenant's list (the names above), and this owner holds nothing there.
		if w := get(e.owner, foreign.String(), nil); w.Code != 403 {
			t.Fatalf("other tenant: %d %s", w.Code, w.Body)
		}
	})
}
