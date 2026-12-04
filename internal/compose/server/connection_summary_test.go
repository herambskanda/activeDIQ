package server

// T-1923: getConnectionSummary over HTTP through the composed handler. The caller holds no permission at
// all (Allow answers false for everything), so a 200 proves the route needs only a session.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/directory/connection"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/jobs"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// sumPorts: an administrator with a session and no grant; anonymous when p.ID is empty.
type sumPorts struct{ p apihost.Principal }

func (s sumPorts) Authenticate(*http.Request) (apihost.Principal, error) {
	if s.p.ID == "" {
		return apihost.Principal{}, apihost.ErrUnauthenticated
	}
	return s.p, nil
}
func (sumPorts) CheckCSRF(*http.Request, apihost.Principal) error { return nil }
func (sumPorts) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return false, nil
}
func (sumPorts) AllowIP(context.Context, string, string) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (sumPorts) AllowPrincipal(context.Context, string, apihost.Principal) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (sumPorts) Fresh(context.Context, apihost.Principal) (bool, error) { return true, nil }

func TestConnectionSummaryOverHTTP(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewDatabase(t)
		d.Migrate(t)
		empty := tenanttest.Seed(t, d.ExecOwner, "A")
		other := tenanttest.Seed(t, d.ExecOwner, "B")
		db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		c, _, err := bootModules(context.Background(), platform.Deps{DB: db, Audit: nopSink{}, Jobs: jobs.NewRegistry(), ReadScopes: &rbac.LateReadScopes{}}, capability.NewSet(), directory.Services{}, owners.Lookup)
		if err != nil {
			t.Fatal(err)
		}
		tags := connectionTags(c.API())
		if len(tags) != 1 {
			t.Fatalf("connections tags: %d", len(tags))
		}
		doc, err := apihost.LoadDocument()
		if err != nil {
			t.Fatal(err)
		}
		pol, err := apihost.LoadPolicy()
		if err != nil {
			t.Fatal(err)
		}
		build := func(p apihost.Principal) http.Handler {
			sp := sumPorts{p: p}
			srv, err := apihost.Build(doc, tags, pol, bootedCatalogue(),
				apihost.Ports{Authn: sp, Authz: sp, Limits: sp, StepUp: sp})
			if err != nil {
				t.Fatal(err)
			}
			return srv
		}
		get := func(srv http.Handler, path string) *httptest.ResponseRecorder {
			r := httptest.NewRequest("GET", path, nil)
			r.RemoteAddr = "203.0.113.7:4444"
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, r)
			return w
		}
		admin := func(tid string) apihost.Principal {
			return apihost.Principal{ID: "admin", Tenant: tid, Kind: apihost.KindSession, SessionID: "sess"}
		}
		count := func(w *httptest.ResponseRecorder) int64 {
			t.Helper()
			if w.Code != 200 || w.Header().Get("Content-Type") == "" {
				t.Fatalf("summary: %d %s", w.Code, w.Body)
			}
			var b map[string]int64
			if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || len(b) != 1 {
				t.Fatalf("body %s (%v): want only connectionCount", w.Body, err)
			}
			return b["connectionCount"]
		}

		// Acceptance 1: no connection, no grant -> 200 {connectionCount:0}.
		if n := count(get(build(admin(empty.String())), "/api/v1/connections/summary")); n != 0 {
			t.Fatalf("empty tenant counted %d", n)
		}
		// Acceptance 2: the same caller gets 403 problem+json from health, not an empty list.
		w := get(build(admin(empty.String())), "/api/v1/connections/health")
		if w.Code != 403 || w.Header().Get("Content-Type") != "application/problem+json" {
			t.Fatalf("health: %d %q %s", w.Code, w.Header().Get("Content-Type"), w.Body)
		}
		// Acceptance 3: no session -> 401.
		if w := get(build(apihost.Principal{}), "/api/v1/connections/summary"); w.Code != 401 {
			t.Fatalf("anonymous summary: %d", w.Code)
		}

		// The count is the tenant's own, whole (not trimmed to a grant).
		reg := connection.NewRegistry(db)
		for i := 0; i < 2; i++ {
			if _, err := reg.Create(context.Background(), other, connection.New{Kind: connection.KindEntraTenant, DisplayName: "t", CredentialID: "11111111-1111-4111-8111-111111111111"}); err != nil {
				t.Fatal(err)
			}
		}
		if n := count(get(build(admin(other.String())), "/api/v1/connections/summary")); n != 2 {
			t.Fatalf("tenant B counted %d, want 2", n)
		}
		if n := count(get(build(admin(empty.String())), "/api/v1/connections/summary")); n != 0 {
			t.Fatalf("tenant A saw tenant B's connections: %d", n)
		}
	})
}
