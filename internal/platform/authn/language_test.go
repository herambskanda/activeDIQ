package authn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitest"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/api"
	"github.com/skenzeriq/activediq/internal/platform/authority"
)

func TestCanonicalLanguage(t *testing.T) {
	good := map[string]string{"de": "de", "pt-br": "pt-BR", "PT-BR": "pt-BR", "zh-hant-tw": "zh-Hant-TW", "en-US": "en-US"}
	for in, want := range good {
		if got, err := CanonicalLanguage(in); err != nil || got != want {
			t.Errorf("CanonicalLanguage(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "d", "und", "x-private", "i-klingon", "en_US", "en US", "en-", "-en", "de'; DROP TABLE x;--",
		"en-US\n", "123", "en-US-aaaaaaaaa", "toolongtoolong-aaaaaaaa-bbbbbbbb-cccccccc-dddddddd-eeeeeeee", "ÄÖ"} {
		if got, err := CanonicalLanguage(in); !errors.Is(err, ErrInvalidLanguage) {
			t.Errorf("CanonicalLanguage(%q) = %q, %v; want ErrInvalidLanguage", in, got, err)
		}
	}
}

func TestProfileHandlersWithoutStoreAre501(t *testing.T) {
	_, err := Handlers{}.GetAccountProfile(context.Background(), api.GetAccountProfileInput{})
	var p *apitypes.Problem
	if !errors.As(err, &p) || p.Status != 501 {
		t.Errorf("err = %v", err)
	}
}

// door authenticates by header: X-Who is the account, X-Tenant its tenant, X-Kind=token a bearer principal.
type langDoor struct{}

func (langDoor) Authenticate(r *http.Request) (apihost.Principal, error) {
	if r.Header.Get("X-Who") == "" {
		return apihost.Principal{}, apihost.ErrUnauthenticated
	}
	p := apihost.Principal{ID: r.Header.Get("X-Who"), Tenant: r.Header.Get("X-Tenant"), Kind: apihost.KindSession, SessionID: "s", CSRF: "c"}
	if r.Header.Get("X-Kind") == "token" {
		p.Kind, p.SessionID, p.CSRF = apihost.KindToken, "", ""
	}
	return p, nil
}
func (langDoor) CheckCSRF(*http.Request, apihost.Principal) error { return nil }
func (langDoor) Allow(context.Context, apihost.Principal, string, string) (bool, error) {
	return true, nil
}
func (langDoor) AllowIP(context.Context, string, string) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (langDoor) AllowPrincipal(context.Context, string, apihost.Principal) (apihost.Decision, error) {
	return apihost.Decision{Allowed: true}, nil
}
func (langDoor) Fresh(context.Context, apihost.Principal) (bool, error) { return true, nil }

// TestAccountLanguageOverHTTP is acceptance 1 end to end: a saved language is returned by the profile
// response, through the real route chain and with every response checked against the contract.
func TestAccountLanguageOverHTTP(t *testing.T) {
	eachAcct(t, func(t *testing.T, e *acctEnv) {
		ctx := context.Background()
		alice, err := e.a.Create(ctx, NewAccount{Tenant: e.ten, Kind: KindLocal, DisplayName: "Alice", CreatedBy: "system"})
		if err != nil {
			t.Fatal(err)
		}
		bob, err := e.a.Create(ctx, NewAccount{Tenant: e.ten, Kind: KindLocal, DisplayName: "Bob", CreatedBy: "system"})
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
		var rec apitest.Recorder
		d := langDoor{}
		srv, err := apihost.Build(doc, apitest.Conform(&rec, Handlers{Profiles: e.a}.Bind()), pol, apitest.Catalogue(doc),
			apihost.Ports{Authn: d, Authz: d, Limits: d, StepUp: d})
		if err != nil {
			t.Fatal(err)
		}
		do := func(method, path, who, body string, hdr ...string) (int, map[string]any) {
			r := httptest.NewRequest(method, path, strings.NewReader(body))
			if body != "" {
				r.Header.Set("Content-Type", "application/json")
			}
			if who != "" {
				r.Header.Set("X-Who", who)
				r.Header.Set("X-Tenant", e.ten.String())
			}
			for i := 0; i+1 < len(hdr); i += 2 {
				r.Header.Set(hdr[i], hdr[i+1])
			}
			w := httptest.NewRecorder()
			srv.ServeHTTP(w, r)
			var m map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &m)
			return w.Code, m
		}

		// No language saved: the profile carries no language member (initLocale then uses Accept-Language).
		code, m := do("GET", "/api/v1/account/profile", alice.ID, "")
		if code != 200 || m["id"] != alice.ID || m["displayName"] != "Alice" {
			t.Fatalf("profile = %d %v", code, m)
		}
		if _, has := m["language"]; has {
			t.Errorf("unset language must be absent, got %v", m["language"])
		}

		// Saved (and canonicalised) language comes back on the profile.
		if code, m := do("PUT", "/api/v1/account/profile/language", alice.ID, `{"language":"pt-br"}`); code != 204 {
			t.Fatalf("PUT = %d %v", code, m)
		}
		if _, m = do("GET", "/api/v1/account/profile", alice.ID, ""); m["language"] != "pt-BR" {
			t.Errorf("language = %v, want pt-BR", m["language"])
		}
		if n := len(e.snk.of(KindAccountLanguageChanged)); n != 1 {
			t.Fatalf("audit events = %d, want 1", n)
		}
		ev := e.snk.of(KindAccountLanguageChanged)[0]
		if ev.Actor.Requester.ID != authority.PrincipalID(alice.ID) || ev.Target.GUID != alice.ID {
			t.Errorf("event actor/target = %+v / %+v", ev.Actor, ev.Target)
		}
		// Same value again: no new event.
		if code, _ := do("PUT", "/api/v1/account/profile/language", alice.ID, `{"language":"pt-BR"}`); code != 204 {
			t.Fatalf("repeat PUT = %d", code)
		}
		if n := len(e.snk.of(KindAccountLanguageChanged)); n != 1 {
			t.Errorf("repeat wrote an event: %d", n)
		}

		// One account's language is not another's, and the account comes from the session only.
		if _, m = do("GET", "/api/v1/account/profile", bob.ID, ""); m["language"] != nil {
			t.Errorf("bob sees language %v", m["language"])
		}

		// Refusals change nothing.
		for _, body := range []string{`{"language":"x-private"}`, `{"language":"und"}`, `{"language":"en_US"}`, `{"language":"de'; DROP TABLE a;--"}`, `{"language":""}`, `{"language":null}`, `{}`, `{"language":"de","account":"` + bob.ID + `"}`} {
			if code, _ := do("PUT", "/api/v1/account/profile/language", alice.ID, body); code != 400 {
				t.Errorf("PUT %s = %d, want 400", body, code)
			}
		}
		if _, m = do("GET", "/api/v1/account/profile", alice.ID, ""); m["language"] != "pt-BR" {
			t.Errorf("language after refusals = %v", m["language"])
		}

		// A bearer principal has no account: 401 on all three.
		for _, c := range [][2]string{{"GET", ""}, {"PUT", `{"language":"de"}`}, {"DELETE", ""}} {
			path := "/api/v1/account/profile"
			if c[0] != "GET" {
				path += "/language"
			}
			if code, _ := do(c[0], path, alice.ID, c[1], "X-Kind", "token"); code != 401 {
				t.Errorf("token %s = %d, want 401", c[0], code)
			}
		}
		if code, _ := do("GET", "/api/v1/account/profile", "", ""); code != 401 {
			t.Errorf("anonymous = %d, want 401", code)
		}

		// Clear.
		if code, _ := do("DELETE", "/api/v1/account/profile/language", alice.ID, ""); code != 204 {
			t.Fatalf("DELETE = %d", code)
		}
		if _, m = do("GET", "/api/v1/account/profile", alice.ID, ""); m["language"] != nil {
			t.Errorf("language after clear = %v", m["language"])
		}
		if code, _ := do("DELETE", "/api/v1/account/profile/language", alice.ID, ""); code != 204 {
			t.Fatalf("repeat DELETE = %d", code)
		}
		if n := len(e.snk.of(KindAccountLanguageChanged)); n != 2 {
			t.Errorf("audit events = %d, want 2 (set, clear)", n)
		}
		if v := rec.All(); len(v) > 0 {
			t.Errorf("contract violations: %v", v)
		}
	})
}

// The table's own check is the backstop behind the API's canonicalisation.
func TestAccountLanguageColumnCheck(t *testing.T) {
	eachAcct(t, func(t *testing.T, e *acctEnv) {
		a, err := e.a.Create(context.Background(), NewAccount{Tenant: e.ten, Kind: KindLocal, DisplayName: "A", CreatedBy: "system"})
		if err != nil {
			t.Fatal(err)
		}
		set := func(v string) error {
			return fixtureAs(e.db, e.ten, `UPDATE public.authn_accounts SET language = $3 WHERE tenant_id = $1 AND id = $2::uuid`, e.ten.String(), a.ID, v)
		}
		if err := set("pt-BR"); err != nil {
			t.Fatalf("valid tag refused: %v", err)
		}
		for _, v := range []string{"", "x-foo", "i-klingon", "en_US", "e", strings.Repeat("a", 36)} {
			if set(v) == nil {
				t.Errorf("database accepted %q", v)
			}
		}
	})
}
