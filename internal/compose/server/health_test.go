package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/compose/config"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	healthapi "github.com/skenzeriq/activediq/internal/platform/health/api"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

type stubPinger struct{ err error }

func (s stubPinger) Ping(context.Context) error { return s.err }

// get serves one anonymous GET through the composed API handler (apihost over the embedded contract).
func getHealth(t *testing.T, p pinger, log *slog.Logger, path string) *httptest.ResponseRecorder {
	t.Helper()
	h, err := buildAPI(config.Config{APIBodyBudget: config.DefaultAPIBodyBudget}, testLimiter(t), healthapi.Bind(newHealth(p, log)))
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// T-0994 AC1: the composed server answers both probes anonymously with {"status":"ok"}.
func TestHealthProbesAreServedAnonymously(t *testing.T) {
	for _, path := range []string{"/api/v1/health/live", "/api/v1/health/ready"} {
		rec := getHealth(t, stubPinger{}, nil, path)
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"status":"ok"}` {
			t.Errorf("%s = %d %q; want 200 {\"status\":\"ok\"}", path, rec.Code, rec.Body.String())
		}
	}
}

// T-0994 AC1: a failing store makes readiness a detail-free 503 problem; the reason is in the log only,
// and liveness does not depend on the store.
func TestHealthReadyFailsWithoutDetailAndLivenessStaysUp(t *testing.T) {
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	failing := stubPinger{errors.New("dial tcp 10.0.0.5:5432: connection refused")}

	rec := getHealth(t, failing, log, "/api/v1/health/ready")
	body := rec.Body.String()
	if rec.Code != http.StatusServiceUnavailable || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") {
		t.Fatalf("ready = %d %v %q; want a 503 problem", rec.Code, rec.Header(), body)
	}
	if strings.Contains(body, "detail") || strings.Contains(body, "10.0.0.5") || strings.Contains(body, "refused") {
		t.Errorf("the not-ready body leaks detail: %q", body)
	}
	if !strings.Contains(logs.String(), "connection refused") {
		t.Errorf("the failure reason did not reach the log: %q", logs.String())
	}
	if rec := getHealth(t, failing, log, "/api/v1/health/live"); rec.Code != http.StatusOK {
		t.Errorf("live = %d with the store down; want 200", rec.Code)
	}
}

// T-0994: against a real database readiness is 200, and a closed store is not ready.
func TestHealthReadyFollowsTheRealStore(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		d := s.NewDatabase(t)
		d.Migrate(t)
		db, err := store.Open(context.Background(), store.Config{DSN: d.AppDSN()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(db.Close)
		if rec := getHealth(t, db, nil, "/api/v1/health/ready"); rec.Code != http.StatusOK {
			t.Fatalf("ready with a live store = %d %q", rec.Code, rec.Body.String())
		}
		db.Close()
		if rec := getHealth(t, db, nil, "/api/v1/health/ready"); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("ready with a closed store = %d %q; want 503", rec.Code, rec.Body.String())
		}
	})
}

// T-1011 AC1: GET /healthz and /readyz (AN-1, nonApiRoutes) answer anonymously as the /api/v1/health
// operations do, status and body, including the detail-free 503 and the log-only reason.
func TestRootProbesAnswerAsTheHealthOperations(t *testing.T) {
	pol, err := apihost.LoadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	serve := func(p pinger, log *slog.Logger, method, path string) *httptest.ResponseRecorder {
		hh := newHealth(p, log)
		h, err := buildAPIPortsWith(config.Config{APIBodyBudget: config.DefaultAPIBodyBudget}, pol, permissionCatalogue(),
			failClosedPorts(testLimiter(t)), healthProbes(hh, log), healthapi.Bind(hh))
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		return rec
	}
	pairs := map[string]string{"/healthz": "/api/v1/health/live", "/readyz": "/api/v1/health/ready"}
	for root, op := range pairs {
		got, want := serve(stubPinger{}, nil, http.MethodGet, root), serve(stubPinger{}, nil, http.MethodGet, op)
		if got.Code != 200 || got.Body.String() != want.Body.String() || got.Header().Get("Content-Type") != want.Header().Get("Content-Type") {
			t.Errorf("%s = %d %q (%s); want as %s: %d %q", root, got.Code, got.Body.String(), got.Header().Get("Content-Type"), op, want.Code, want.Body.String())
		}
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	failing := stubPinger{errors.New("dial tcp 10.0.0.5:5432: connection refused")}
	rec := serve(failing, log, http.MethodGet, "/readyz")
	if rec.Code != http.StatusServiceUnavailable || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/problem+json") ||
		strings.Contains(rec.Body.String(), "10.0.0.5") || strings.Contains(rec.Body.String(), "detail") {
		t.Errorf("/readyz with the store down = %d %q; want a detail-free 503 problem", rec.Code, rec.Body.String())
	}
	if rec := serve(failing, log, http.MethodGet, "/healthz"); rec.Code != http.StatusOK {
		t.Errorf("/healthz with the store down = %d; want 200", rec.Code)
	}
	if rec := serve(stubPinger{}, nil, http.MethodPost, "/healthz"); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d; want 405", rec.Code)
	}
}
