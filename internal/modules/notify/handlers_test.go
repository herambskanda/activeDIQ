package notify_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/notify"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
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
	h := &notify.Handlers{Runner: e.runner, StepUp: su}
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
