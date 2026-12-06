package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/directory"
	"github.com/skenzeriq/activediq/internal/platform"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/capability"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/owners"
)

// Unconfigured, the attestation is not offered: its routes answer 404 (Attester nil) while the tag stays
// mounted for getConnectionSummary, which needs no attestation.
func Test_attestation_unconfigured_still_mounts_summary(t *testing.T) {
	att, err := attestationConfig(config.Config{})
	if err != nil {
		t.Fatal(err)
	}
	c, _, err := bootModules(context.Background(), platform.Deps{Audit: nopSink{}, Attestation: att}, capability.NewSet(), directory.Services{}, owners.Lookup)
	if err != nil || len(connectionTags(c.API())) != 1 {
		t.Fatalf("tags %d err %v", len(connectionTags(c.API())), err)
	}
}

// Mounted, the callback is reachable without a session (it is the one anonymous route) and the two
// authenticated routes stay behind the fail-closed ports.
func Test_attestation_routes_with_fail_closed_ports(t *testing.T) {
	cfg := config.Config{APIBodyBudget: config.DefaultAPIBodyBudget, AttestClientID: "app", PublicURL: "https://diq.example.com/"}
	att, err := attestationConfig(cfg)
	if err != nil || att.Origin != "https://diq.example.com" {
		t.Fatalf("config %+v err %v", att, err)
	}
	c, _, err := bootModules(context.Background(), platform.Deps{Audit: nopSink{}, Attestation: att}, capability.NewSet(), directory.Services{}, owners.Lookup)
	if err != nil || len(connectionTags(c.API())) != 1 {
		t.Fatalf("boot: %v", err)
	}
	h, err := buildAPI(cfg, testLimiter(t), connectionTags(c.API())...)
	if err != nil {
		t.Fatal(err)
	}
	for target, want := range map[string]int{
		"POST /api/v1/connections/850bdd5e-ceb9-4b22-8cd6-084a2b7d906a/takeover-attestation":        401,
		"PUT /api/v1/connections/850bdd5e-ceb9-4b22-8cd6-084a2b7d906a/takeover-attestation/max-age": 401,
	} {
		method, path, _ := splitOnce(target)
		w := httptest.NewRecorder()
		var body io.Reader
		if method == "PUT" {
			body = strings.NewReader(`{"maxAgeSeconds":3600}`)
		}
		r := httptest.NewRequest(method, path, body)
		if body != nil {
			r.Header.Set("Content-Type", "application/json")
		}
		r.RemoteAddr = "203.0.113.7:1"
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s: %d want %d", target, w.Code, want)
		}
	}
	// A callback with an unusable state is the fixed failure redirect, never an error page. It needs a
	// database for a real state, so only the stateless refusal is driven here.
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/api/v1/connections/takeover-attestation/callback?state=nonsense&code=x", nil)
	r.RemoteAddr = "203.0.113.7:1"
	h.ServeHTTP(w, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") == "" {
		t.Fatalf("callback: %d %q", w.Code, w.Header().Get("Location"))
	}
}

func splitOnce(s string) (string, string, bool) {
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			return s[:i], s[i+1:], true
		}
	}
	return s, "", false
}

type nopSink struct{}

func (nopSink) Append(context.Context, store.Tx, audit.Event) error { return nil }

// connectionTags keeps the connections module's route tags: other modules (notify) register theirs
// whether or not an attestation app is configured, and these tests are about the attestation only.
func connectionTags(all []apihost.TagHandlers) []apihost.TagHandlers {
	var out []apihost.TagHandlers
	for _, t := range all {
		if t.Tag() == "connections" {
			out = append(out, t)
		}
	}
	return out
}
