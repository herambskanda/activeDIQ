package directory_test

// ADR-0011 SE4 "search text", rule 15, at the console's route: POST /api/v1/directory/search carries the
// query in its body, so no line of any log the request touches (the apihost pipeline's request-failed line,
// the handler's, the service's, the default logger's) may hold the text, a part of it or a hash of it. The
// route is the real one: apihost.Build over the generated directory routes, directory.Handlers and
// search.Service, with only the directory index faked (it is the one thing a log test does not need).

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/directory/search"
	"github.com/skenzeriq/activediq/internal/directory/search/searchtest"
	"github.com/skenzeriq/activediq/internal/modules/directory"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/authz/authztest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/reportsql"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }
func (l *logBuf) String() string              { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type routeScopes struct {
	scope authz.ReadScope
	err   error
}

func (r routeScopes) ReadScope(context.Context, tenant.ID, authority.Chain, authz.Permission) (authz.ReadScope, error) {
	return r.scope, r.err
}

type routeIndex struct{ err error }

func (r routeIndex) Search(context.Context, store.Tx, tenant.ID, reportsql.SearchScopes, inventory.SearchRequest) (inventory.SearchResult, error) {
	return inventory.SearchResult{}, r.err
}
func (routeIndex) SearchMetadata(context.Context, store.Tx, tenant.ID, authz.ReadScope, time.Time, []reportsql.SearchHit) (map[inventory.SearchRef]inventory.SearchMeta, error) {
	return nil, nil
}

type routeTenants struct{}

func (routeTenants) WithTenant(ctx context.Context, _ tenant.ID, fn func(context.Context, store.Tx) error) error {
	return fn(ctx, &storetest.FakeTx{})
}

type routePorts struct{ tenant string }

func (p routePorts) Authenticate(*http.Request) (apihost.Principal, error) {
	return apihost.Principal{ID: "acct-1", Tenant: p.tenant, Kind: apihost.KindSession, SessionID: "s"}, nil
}
func (routePorts) CheckCSRF(*http.Request, apihost.Principal) error { return nil }
func (routePorts) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return true, nil
}
func (routePorts) AllowPrincipal(context.Context, string, apihost.Principal) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (routePorts) AllowIP(context.Context, string, string) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (routePorts) Fresh(context.Context, apihost.Principal) (bool, error) { return true, nil }

func searchRouteServer(t *testing.T, sc routeScopes, ix routeIndex, logs *logBuf) http.Handler {
	t.Helper()
	log := slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	old := slog.Default()
	slog.SetDefault(log)
	t.Cleanup(func() { slog.SetDefault(old) })
	cur := searchtest.New(1)
	svc := &search.Service{DB: routeTenants{}, Scopes: sc, Index: ix, Cursors: cur, Log: log}
	tag := directory.Handlers{Searcher: svc, Log: log}.Bind()
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	rp := routePorts{tenant: tenant.New().String()}
	srv, err := apihost.Build(doc, []apihost.TagHandlers{tag}, pol, apitest.Catalogue(doc),
		apihost.Ports{Authn: rp, Authz: rp, Limits: rp, StepUp: rp}, apihost.WithLogger(log))
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func Test_search_route_logs_no_query_text(t *testing.T) {
	ou := authztest.ReadScope(authz.ScopeGrant{Include: []authz.ScopeTerm{{Kind: authz.TermSubtree, Connection: authz.ObjectID{15: 1}, Root: authz.ObjectID{15: 2}}}})
	digits := "123456123456123456123456123456123456123456123456"
	cases := []struct {
		name  string
		q     string
		sc    routeScopes
		ix    routeIndex
		wantC int
	}{
		{"served", "Xyzzyplugh Quuxbaz", routeScopes{scope: ou}, routeIndex{}, 200},
		{"served_upn", "quuxbaz.zork@plugh.example.test", routeScopes{scope: ou}, routeIndex{}, 200},
		{"served_sid", "S-1-5-21-7771-8882-9993-4441", routeScopes{scope: ou}, routeIndex{}, 200},
		{"refused_recovery_password", digits, routeScopes{scope: ou}, routeIndex{}, 400},
		{"refused_dashed_recovery_password", "123456-123456-123456-123456-123456-123456-123456-123456", routeScopes{scope: ou}, routeIndex{}, 400},
		{"refused_nul", "nulq\x00uery", routeScopes{scope: ou}, routeIndex{}, 400},
		{"refused_too_long", strings.Repeat("longquerytext", 30), routeScopes{scope: ou}, routeIndex{}, 400},
		{"forbidden", "zorkmid lookup", routeScopes{err: authz.ErrOwnerDead}, routeIndex{}, 403},
		{"index_error", "grue lantern", routeScopes{scope: ou}, routeIndex{err: errors.New("connection reset")}, 500},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var logs logBuf
			srv := searchRouteServer(t, c.sc, c.ix, &logs)
			body := `{"q":` + jsonString(c.q) + `}`
			r := httptest.NewRequest("POST", "/api/v1/directory/search", strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.RemoteAddr = "203.0.113.7:4444"
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, r)
			if c.wantC != 0 && w.Code != c.wantC {
				t.Fatalf("status %d (%s), want %d", w.Code, w.Body, c.wantC)
			}
			out := logs.String()
			if c.wantC == 200 && !strings.Contains(out, "rune_length=") {
				// The served path does log (length and class); an empty capture would make the check vacuous.
				t.Fatalf("the served query logged no length: the capture is not wired to the route:\n%s", out)
			}
			assertNoQueryText(t, "log", out, c.q)
			// The refusal and the error response are not a second sink.
			assertNoQueryText(t, "response", w.Body.String(), c.q)
		})
	}
}

// assertNoQueryText fails when out holds the text, a token of it, a long fragment of it or a digest of it
// in the encodings a logger could use.
func assertNoQueryText(t *testing.T, where, out, q string) {
	t.Helper()
	if out == "" {
		return
	}
	needles := map[string]bool{q: true}
	for _, tok := range strings.FieldsFunc(q, func(r rune) bool { return r == ' ' || r == '@' || r == '\\' || r == '-' || r == '.' }) {
		if len(tok) >= 4 {
			needles[tok] = true
		}
	}
	if len(q) > 12 {
		needles[q[:8]], needles[q[len(q)-8:]] = true, true
	}
	b := []byte(q)
	s256, s1, m5, s512 := sha256.Sum256(b), sha1.Sum(b), md5.Sum(b), sha512.Sum512(b)
	for _, d := range [][]byte{s256[:], s1[:], m5[:], s512[:]} {
		needles[hex.EncodeToString(d)] = true
		needles[strings.ToUpper(hex.EncodeToString(d))] = true
		needles[base64.StdEncoding.EncodeToString(d)] = true
		needles[base64.RawURLEncoding.EncodeToString(d)] = true
		// A truncated digest is still a hash of the text.
		needles[hex.EncodeToString(d)[:16]] = true
	}
	needles[base64.StdEncoding.EncodeToString(b)] = true
	needles[hex.EncodeToString(b)] = true
	delete(needles, "")
	for n := range needles {
		if strings.Contains(out, n) || strings.Contains(strings.ToLower(out), strings.ToLower(n)) {
			t.Errorf("the %s holds %.12q (of the query text):\n%s", where, n, out)
		}
	}
	if strings.Contains(q, "\x00") && strings.Contains(out, `\x00`) {
		t.Errorf("the %s holds the query's NUL byte", where)
	}
}

func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteString(hex.EncodeToString([]byte{byte(r)}))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func (routeIndex) Recents(context.Context, store.Tx, tenant.ID, reportsql.SearchScopes, string, []reportsql.SearchType, int) (inventory.SearchResult, error) {
	return inventory.SearchResult{}, nil
}

func (routeIndex) RecordOpened(context.Context, store.Tx, tenant.ID, string, string, string, time.Time) error {
	return nil
}
