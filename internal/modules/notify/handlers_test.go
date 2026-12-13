package notify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/notify"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
	"github.com/skenzeriq/activediq/internal/platform/tenant/tenanttest"
)

// httpPorts authenticates one principal, allows every permission (the RBAC decision is the Action's own)
// and reports whether a fresh multi-factor check exists.
type httpPorts struct {
	p     apihost.Principal
	stale bool
}

func (x httpPorts) Authenticate(*http.Request) (apihost.Principal, error) { return x.p, nil }
func (httpPorts) CheckCSRF(*http.Request, apihost.Principal) error        { return nil }
func (httpPorts) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return true, nil
}
func (httpPorts) AllowIP(context.Context, string, string) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (httpPorts) AllowPrincipal(context.Context, string, apihost.Principal) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (x httpPorts) Fresh(context.Context, apihost.Principal) (bool, error) { return !x.stale, nil }

type stepUpStub struct {
	fresh bool
	err   error
}

func (s stepUpStub) Fresh(context.Context, tenant.ID, string) (bool, error) { return s.fresh, s.err }

func (e *env) api(t *testing.T, px httpPorts) http.Handler {
	t.Helper()
	return e.apiWith(t, px, nil, stepUpStub{fresh: !px.stale})
}

// apiWith builds the host with an optional policy edit and the handler's own step-up port.
func (e *env) apiWith(t *testing.T, px httpPorts, edit func(*apihost.Policy), su notify.StepUp) http.Handler {
	t.Helper()
	doc, err := apihost.LoadDocument()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(&pol)
	}
	if px.p.ID == "" {
		px.p = apihost.Principal{ID: "olga", Tenant: e.tid.String(), Kind: apihost.KindSession, SessionID: "s"}
	}
	h := &notify.Handlers{DB: e.db, Runner: e.runner, StepUp: su, Log: e.log}
	srv, err := apihost.Build(doc, []apihost.TagHandlers{h.Bind()}, pol, apitest.Catalogue(doc),
		apihost.Ports{Authn: px, Authz: px, Limits: px, StepUp: px})
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func put(h http.Handler, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PUT", "/api/v1/notify/settings", bytes.NewReader([]byte(body)))
	r.RemoteAddr = "203.0.113.7:4444"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The policy carries the step-up row for the permission (TM-D30 SX-7).
func TestPolicyHasStepUpRow(t *testing.T) {
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(pol.StepUp, string(notify.PermUpdateSettings)) {
		t.Fatalf("policy.yaml has no stepUp row for %s: %v", notify.PermUpdateSettings, pol.StepUp)
	}
}

// Acceptance 1: without a fresh step-up the call is refused with the step-up problem type before the
// Action runs, and nothing is written or audited.
func TestPutWithoutFreshStepUpIsRefused(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		w := put(e.api(t, httpPorts{stale: true}), `{"allowedDomains":["ok.example"]}`)
		if w.Code != 401 || !strings.Contains(w.Body.String(), "/problems/step-up-required") {
			t.Fatalf("got %d %s", w.Code, w.Body.String())
		}
		if got := e.get(t); len(got.AllowedDomains) != 0 || got.Version != 0 {
			t.Fatalf("a refused call changed state: %+v", got)
		}
		if len(e.rec.evs) != 0 {
			t.Fatalf("a refused call was audited as a change: %d events", len(e.rec.evs))
		}
	})
}

// The handler asks the step-up port itself: with the policy row removed (the chain no longer asks), a
// stale session, a failing checker or a missing port still refuses and writes nothing.
func TestPutRefusesWithoutPolicyRow(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		noRow := func(p *apihost.Policy) {
			p.StepUp = slices.DeleteFunc(slices.Clone(p.StepUp), func(x string) bool { return x == string(notify.PermUpdateSettings) })
		}
		for name, su := range map[string]notify.StepUp{
			"stale":   stepUpStub{fresh: false},
			"error":   stepUpStub{fresh: true, err: errors.New("down")},
			"no port": nil,
		} {
			w := put(e.apiWith(t, httpPorts{}, noRow, su), `{"allowedDomains":["ok.example"]}`)
			if w.Code < 400 {
				t.Errorf("%s: got %d %s", name, w.Code, w.Body.String())
			}
			if name == "stale" && (w.Code != 401 || !strings.Contains(w.Body.String(), "/problems/step-up-required")) {
				t.Errorf("stale: got %d %s", w.Code, w.Body.String())
			}
		}
		if got := e.get(t); got.Version != 0 || len(e.rec.evs) != 0 {
			t.Fatalf("a refused call changed state or audit: %+v, %d events", got, len(e.rec.evs))
		}
	})
}

func TestPutWithStepUpAppliesAndReportsVersion(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		h := e.api(t, httpPorts{})
		w := put(h, `{"allowedDomains":["Ok.Example"],"relay":{"host":"smtp.ok.example","security":"starttls","from":"noreply@ok.example"}}`)
		if w.Code != 200 {
			t.Fatalf("got %d %s", w.Code, w.Body.String())
		}
		var out struct{ Version int }
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.Version != 1 {
			t.Fatalf("body %s", w.Body.String())
		}
		if w.Header().Get("ActiveDIQ-Operation-Id") == "" {
			t.Fatal("no operation id header")
		}
		got := e.get(t)
		if !slices.Equal(got.AllowedDomains, []string{"ok.example"}) || got.Relay == nil || got.Relay.Port != 587 {
			t.Fatalf("stored %+v", got)
		}
		if ev := e.rec.last(); string(ev.Kind) != string(notify.AuditSettingsUpdated) {
			t.Fatalf("audit kind %q", ev.Kind)
		}
	})
}

func TestPutRefusals(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		h := e.api(t, httpPorts{})
		for name, body := range map[string]string{
			"plaintext without opt-in": `{"allowedDomains":[],"relay":{"host":"smtp.ok.example","security":"none","from":"a@ok.example"}}`,
			"wildcard domain":          `{"allowedDomains":["*.ok.example"]}`,
			"unknown member":           `{"allowedDomains":[],"extra":1}`,
			"missing domains":          `{}`,
		} {
			if w := put(h, body); w.Code != 400 {
				t.Errorf("%s: got %d %s", name, w.Code, w.Body.String())
			}
		}
		if got := e.get(t); got.Version != 0 {
			t.Fatalf("a refused call changed state: %+v", got)
		}
	})
}

// The permission is personal to an account: an API token is refused even if it somehow had a fresh check.
func TestPutRefusesToken(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		h := e.api(t, httpPorts{p: apihost.Principal{ID: "olga", Tenant: e.tid.String(), Kind: apihost.KindToken}})
		if w := put(h, `{"allowedDomains":[]}`); w.Code != 403 {
			t.Fatalf("got %d %s", w.Code, w.Body.String())
		}
		if got := e.get(t); got.Version != 0 {
			t.Fatalf("a refused call changed state: %+v", got)
		}
	})
}

// The read is personal to an account too: an API token is refused although the ports allow every permission.
func TestGetRefusesToken(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		h := e.api(t, httpPorts{p: apihost.Principal{ID: "olga", Tenant: e.tid.String(), Kind: apihost.KindToken}})
		r := httptest.NewRequest("GET", "/api/v1/notify/settings", nil)
		r.RemoteAddr = "203.0.113.7:4444"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 || strings.Contains(w.Body.String(), "allowedDomains") {
			t.Fatalf("got %d %s", w.Code, w.Body.String())
		}
	})
}

func putCreds(h http.Handler, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("PUT", "/api/v1/notify/settings/credentials", strings.NewReader(body))
	r.RemoteAddr = "203.0.113.7:4444"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func getSettings(t *testing.T, h http.Handler) string {
	t.Helper()
	r := httptest.NewRequest("GET", "/api/v1/notify/settings", nil)
	r.RemoteAddr = "203.0.113.7:4444"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("read: %d %s", w.Code, w.Body.String())
	}
	return w.Body.String()
}

const (
	credsBody  = `{"username":"relay-user","password":"` + relayPassword + `"}`
	startRelay = `{"allowedDomains":["ok.example"],"relay":{"host":"smtp.ok.example","security":"starttls","from":"noreply@ok.example"}}`
)

// The password set over HTTP appears in no response, log line or audit event; reads answer the user name
// and passwordSet; clearCredentials removes the login.
func TestSMTPPassword_NeverLeaks(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, st := credEnv(t, s)
		var logs bytes.Buffer
		e.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		prev := slog.Default()
		slog.SetDefault(e.log)
		defer slog.SetDefault(prev)
		h := e.api(t, httpPorts{})
		var seen []string
		keep := func(w *httptest.ResponseRecorder, want int) {
			t.Helper()
			if w.Code != want {
				t.Fatalf("got %d %s, want %d", w.Code, w.Body.String(), want)
			}
			seen = append(seen, w.Body.String(), fmt.Sprint(w.Header()))
		}
		keep(putCreds(h, credsBody), 400) // no relay yet
		keep(put(h, startRelay), 200)
		keep(putCreds(h, `{"username":"bad\nuser","password":"`+relayPassword+`"}`), 400)
		keep(putCreds(h, `{"username":"relay-user","password":"`+relayPassword+`","extra":1}`), 400)
		keep(putCreds(h, `{"username":"relay-user","password":"`+relayPassword+`"`), 400)
		ok := putCreds(h, credsBody)
		keep(ok, 200)
		if ok.Header().Get("ActiveDIQ-Operation-Id") == "" {
			t.Fatal("no operation id header")
		}
		body := getSettings(t, h)
		if !strings.Contains(body, `"username":"relay-user"`) || !strings.Contains(body, `"passwordSet":true`) {
			t.Fatalf("read %s", body)
		}
		seen = append(seen, body, logs.String())
		e.rec.mu.Lock()
		seen = append(seen, mustJSON(t, e.rec.evs))
		e.rec.mu.Unlock()
		for i, v := range seen {
			if strings.Contains(v, relayPassword) {
				t.Errorf("password leaked in item %d: %s", i, v)
			}
		}
		keep(put(h, strings.TrimSuffix(startRelay, "}")+`,"clearCredentials":true}`), 200)
		if got := e.get(t).Relay; got.PasswordSet || got.Username != "" {
			t.Fatalf("clearCredentials ignored: %+v", got)
		}
		_ = st
	})
}

func TestSetNotifyCredentials_Refusals(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, _ := credEnv(t, s)
		if w := put(e.api(t, httpPorts{}), startRelay); w.Code != 200 {
			t.Fatalf("relay: %d %s", w.Code, w.Body.String())
		}
		token := httpPorts{p: apihost.Principal{ID: "olga", Tenant: e.tid.String(), Kind: apihost.KindToken}}
		if w := putCreds(e.api(t, token), credsBody); w.Code != 403 {
			t.Errorf("token principal: %d %s", w.Code, w.Body.String())
		}
		w := putCreds(e.api(t, httpPorts{stale: true}), credsBody)
		if w.Code != 401 || !strings.Contains(w.Body.String(), "/problems/step-up-required") {
			t.Errorf("stale step-up: %d %s", w.Code, w.Body.String())
		}
		// The handler asks for the step-up itself, with the policy row removed.
		noRow := func(p *apihost.Policy) {
			p.StepUp = slices.DeleteFunc(slices.Clone(p.StepUp), func(x string) bool { return x == string(notify.PermUpdateSettings) })
		}
		if w := putCreds(e.apiWith(t, httpPorts{}, noRow, stepUpStub{}), credsBody); w.Code != 401 {
			t.Errorf("no policy row: %d %s", w.Code, w.Body.String())
		}
		if e.get(t).Relay.PasswordSet {
			t.Fatal("a refused call stored a password")
		}
	})
}

// Tenant B, through its own principal, can neither set, read nor unseal tenant A's relay login.
func TestSMTPCredentials_TenantIsolation(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e, st := credEnv(t, s)
		ctx := context.Background()
		h := e.api(t, httpPorts{})
		if w := put(h, startRelay); w.Code != 200 {
			t.Fatalf("relay: %d %s", w.Code, w.Body.String())
		}
		if w := putCreds(h, credsBody); w.Code != 200 {
			t.Fatalf("credentials: %d %s", w.Code, w.Body.String())
		}
		before := e.get(t)
		other := tenanttest.Seed(t, e.owner, "B")
		hb := e.api(t, httpPorts{p: apihost.Principal{ID: "olga", Tenant: other.String(), Kind: apihost.KindSession, SessionID: "b"}})
		if w := putCreds(hb, `{"username":"intruder","password":"intruder-pw"}`); w.Code != 400 {
			t.Errorf("tenant B set a login with no relay of its own: %d %s", w.Code, w.Body.String())
		}
		if body := getSettings(t, hb); strings.Contains(body, "relay-user") || strings.Contains(body, "ok.example") {
			t.Errorf("tenant B read %s", body)
		}
		// Row-level security, with no filter of our own: a raw read as B returns no row at all.
		if err := e.db.WithTenant(ctx, other, func(ctx context.Context, tx store.Tx) error {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.notify_settings`).Scan(&n); err != nil {
				return err
			}
			if n != 0 {
				t.Errorf("tenant B's unfiltered SELECT returned %d rows of another tenant", n)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		// Even asked for A by id, B's transaction holds only B's row.
		if err := e.db.WithTenant(ctx, other, func(ctx context.Context, tx store.Tx) error {
			got, pw, err := st.ForSend(ctx, e.tid, tx)
			defer pw.Destroy()
			if got.Relay != nil || !pw.IsEmpty() {
				t.Errorf("tenant B's transaction saw tenant A's login: %+v", got.Relay)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if after := e.get(t); after.Version != before.Version || after.Relay.Username != "relay-user" || !after.Relay.PasswordSet {
			t.Fatalf("tenant A changed: %+v", after)
		}
	})
}
