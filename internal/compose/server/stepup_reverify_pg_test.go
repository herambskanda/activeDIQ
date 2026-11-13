package server

import (
	"context"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/httpx/authnhttp"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const stepUpPath = "/api/v1/auth/step-up"

// enrollTOTP provisions the tenant's DEK (chainSetup's own key source needs one provisioned before any
// enrolment can seal a seed under it; nothing before this ticket needed one) and creates and activates
// one console TOTP enrolment for the chain's account, returning its raw seed (decoded from the base32
// text a user would type into an authenticator app) so the test can compute a real code with totpCode.
func (e *chainEnv) enrollTOTP(t *testing.T) []byte {
	t.Helper()
	// Provision through the console's own key store (e.keys), not a separate keystest instance: a fresh
	// keystest.New wraps DEKs under its own random KEK, so a different instance given the same label
	// could not unwrap what this one seals (keys: UnwrapFailed).
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		return e.keys.Provision(ctx, tx, e.ten)
	}); err != nil {
		t.Fatal(err)
	}
	var seed []byte
	var id string
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		p, err := e.console.StepUp.TOTP.Enroll(ctx, tx, e.ten, authn.Subject{AccountID: e.acct}, "console")
		if err != nil {
			return err
		}
		id = p.ID
		p.Seed.Expose(func(b []byte) { seed, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(string(b)) })
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Activate with the PREVIOUS step's code, not the current one: the console has no injected clock
	// here (real wall time), and a caller of this helper computes its own verification code against
	// "now" moments later. Spending the current step during activation would make that an instant
	// replay whenever both calls land in the same 30-second window.
	if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
		return e.console.StepUp.TOTP.Activate(ctx, tx, e.ten, id, totpCode(seed, time.Now().Add(-authn.StepSeconds*time.Second)))
	}); err != nil {
		t.Fatal(err)
	}
	return seed
}

func wantStepUpRefusedResp(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "/problems/step-up-refused") || strings.Contains(w.Body.String(), `"detail"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}

// T-1489 AC1: a signed-in session (which never passed MFA at sign-in) and a correct TOTP code succeed
// with 204 and no body, and the step-up-gated action that was refused before the call now proceeds.
func TestReverifyStepUpThroughTheMountedRoutes(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t, e.grant(chainPerm))
		seed := e.enrollTOTP(t)
		tok := e.signIn(t, nil) // no MFA at sign-in: step-up-gated actions start refused

		start := "/api/v1/connections/" + string(e.conn.ID) + "/takeover-attestation"
		if w := e.do(h, tok, http.MethodPost, start, ""); w.Code != http.StatusUnauthorized {
			t.Fatalf("gated action before step-up: %d %s, want step-up-required", w.Code, w.Body)
		}

		w := e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"`+totpCode(seed, time.Now())+`"}`)
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Fatalf("POST /auth/step-up: %d %s", w.Code, w.Body)
		}

		if w := e.do(h, tok, http.MethodPost, start, ""); w.Code != http.StatusOK {
			t.Errorf("gated action after step-up: %d %s", w.Code, w.Body)
		}
	})
}

// T-1489 AC2: no enrolled factor, a wrong code and a replayed code all answer the identical 403
// step-up-refused, with no detail naming which cause or enrolment matched.
func TestReverifyStepUpRefusalsAreOneShape(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t, e.grant(chainPerm))
		tok := e.signIn(t, nil)

		wantStepUpRefusedResp(t, e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"000000"}`))

		seed := e.enrollTOTP(t)
		wantStepUpRefusedResp(t, e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"000000"}`))

		good := totpCode(seed, time.Now())
		if w := e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"`+good+`"}`); w.Code != http.StatusNoContent {
			t.Fatalf("first use of a good code: %d %s", w.Code, w.Body)
		}
		wantStepUpRefusedResp(t, e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"`+good+`"}`))
	})
}

// A session with no interactive second factor (an API token has none) and a missing or revoked session
// are the ordinary 401, never the step-up 403: there is no caller to grant freshness to.
func TestReverifyStepUpWithoutALiveSessionIs401(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t, e.grant(chainPerm))
		tok := e.signIn(t, nil)
		if err := e.sess.Logout(context.Background(), tok); err != nil {
			t.Fatal(err)
		}
		w := e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"000000"}`)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "/problems/unauthenticated") {
			t.Fatalf("revoked session: %d %s", w.Code, w.Body)
		}
	})
}

// problemShape is the stable part of a problem+json body: its type, status and the set of members.
func problemShape(t *testing.T, w *httptest.ResponseRecorder) (typ string, status int, keys []string) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("not a problem body: %d %q", w.Code, w.Body)
	}
	typ, _ = m["type"].(string)
	for k := range m {
		if k != "instance" && k != "requestId" && k != "traceId" { // per-request identifiers
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return typ, w.Code, keys
}

// normalBody is a problem body without its per-request trace id.
func normalBody(w *httptest.ResponseRecorder) string {
	var m map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &m)
	delete(m, "traceId")
	b, _ := json.Marshal(m)
	return string(b)
}

// T-1489 AC2: every way the code can fail (wrong, replayed, no enrolment, paused budget) answers the
// same problem type, status and body shape, and none names an enrolment. Requests that never reach the
// handler (no session, dead session, missing CSRF) are refused by the platform before any code is
// looked at (401 /problems/unauthenticated, or 403 /problems/csrf-failed for a missing CSRF header, as
// for every cookie-session route); they carry no cause beyond that and name no enrolment.
func TestReverifyStepUpRefusalTable(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t, e.grant(chainPerm))
		tok := e.signIn(t, nil)

		type got struct {
			name string
			w    *httptest.ResponseRecorder
		}
		var guessRefusals []got
		add := func(name string, w *httptest.ResponseRecorder) { guessRefusals = append(guessRefusals, got{name, w}) }

		add("no enrolment", e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"000000"}`))
		seed := e.enrollTOTP(t)
		add("wrong code", e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"000000"}`))
		good := totpCode(seed, time.Now())
		if w := e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"`+good+`"}`); w.Code != http.StatusNoContent {
			t.Fatalf("good code: %d %s", w.Code, w.Body)
		}
		add("replayed code", e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"`+good+`"}`))
		// Exhaust the enrolment's failure budget (ENH-09 §5) directly in the database, not through the
		// route: ten guesses through the route would trip the per-principal rate class (429) first and the
		// paused branch (ErrFactorPaused -> 403 step-up-refused) would never be exercised. A correct code
		// from the next step must then be refused exactly like any other code failure.
		if err := e.db.WithTenant(context.Background(), e.ten, func(ctx context.Context, tx store.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO public.authn_totp_failures (tenant_id, enrollment_id, at)
				SELECT tenant_id, id, now() FROM public.authn_authenticator_enrollments
				CROSS JOIN generate_series(1, $2::int) WHERE account_id = $1::uuid AND state = 'active'`, e.acct, authn.MaxFailuresPerHour)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		add("exhausted budget", e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"`+totpCode(seed, time.Now().Add(authn.StepSeconds*time.Second))+`"}`))

		for _, g := range guessRefusals {
			wantStepUpRefusedResp(t, g.w)
		}
		wt, ws, wk := problemShape(t, guessRefusals[0].w)
		for _, g := range guessRefusals[1:] {
			gt, gs, gk := problemShape(t, g.w)
			if gt != wt || gs != ws || strings.Join(gk, ",") != strings.Join(wk, ",") || normalBody(g.w) != normalBody(guessRefusals[0].w) {
				t.Errorf("%s differs from %s: %q vs %q", g.name, guessRefusals[0].name, g.w.Body, guessRefusals[0].w.Body)
			}
		}

		// Not reaching the handler: platform refusals, no enrolment named, no 2xx.
		dead := e.signIn(t, nil)
		if err := e.sess.Logout(context.Background(), dead); err != nil {
			t.Fatal(err)
		}
		noCSRF := httptest.NewRequest(http.MethodPost, stepUpPath, strings.NewReader(`{"code":"000000"}`))
		noCSRF.Header.Set("Content-Type", "application/json")
		noCSRF.AddCookie(authnhttp.SessionCookie(tok, time.Hour))
		noCSRF.RemoteAddr = "203.0.113.7:1"
		wNoCSRF := httptest.NewRecorder()
		h.ServeHTTP(wNoCSRF, noCSRF)
		noSession := httptest.NewRequest(http.MethodPost, stepUpPath, strings.NewReader(`{"code":"000000"}`))
		noSession.Header.Set("Content-Type", "application/json")
		noSession.RemoteAddr = "203.0.113.7:1"
		wNoSession := httptest.NewRecorder()
		h.ServeHTTP(wNoSession, noSession)

		platform := []got{{"dead session", e.do(h, dead, http.MethodPost, stepUpPath, `{"code":"000000"}`)}, {"missing CSRF", wNoCSRF}, {"no session", wNoSession}}
		for _, g := range platform {
			if g.w.Code == http.StatusNoContent || strings.Contains(strings.ToLower(g.w.Body.String()), "enrol") {
				t.Errorf("%s: %d %s", g.name, g.w.Code, g.w.Body)
			}
			if g.w.Code >= 500 {
				t.Errorf("%s: %d %s", g.name, g.w.Code, g.w.Body)
			}
		}
		t0, s0, k0 := problemShape(t, platform[0].w)
		if s0 != http.StatusUnauthorized || !strings.Contains(t0, "/problems/unauthenticated") {
			t.Fatalf("dead session: %d %s", platform[0].w.Code, platform[0].w.Body)
		}
		if gt, gs, gk := problemShape(t, platform[1].w); gs != http.StatusForbidden || gt != "/problems/csrf-failed" || strings.Join(gk, ",") != strings.Join(k0, ",") {
			t.Errorf("missing CSRF: %d %s", platform[1].w.Code, platform[1].w.Body)
		}
		if gt, gs, gk := problemShape(t, platform[2].w); gs != s0 || gt != t0 || strings.Join(gk, ",") != strings.Join(k0, ",") {
			t.Errorf("no session: %d %s", platform[2].w.Code, platform[2].w.Body)
		}
		// The still-valid session was never made fresh by any refusal after the first success? It was
		// made fresh once by the good code; the point of this test is the shapes above.
	})
}

// T-1489 AC4: a request body that carries a freshness flag or any forged member does not make the
// session fresh. The code is the only input; the server decides freshness from its own mfa_at.
func TestReverifyStepUpIgnoresForgedFreshness(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t, e.grant(chainPerm))
		seed := e.enrollTOTP(t)
		_ = seed
		tok := e.signIn(t, nil)
		start := "/api/v1/connections/" + string(e.conn.ID) + "/takeover-attestation"

		forged := []string{
			`{"code":"000000","freshStepUp":true}`,
			`{"code":"000000","fresh":true,"mfaAt":"2099-01-01T00:00:00Z","amr":["mfa"]}`,
			`{"freshStepUp":true}`,
		}
		for _, body := range forged {
			w := e.do(h, tok, http.MethodPost, stepUpPath, body)
			if w.Code == http.StatusNoContent || w.Code >= 500 {
				t.Fatalf("forged body %s: %d %s", body, w.Code, w.Body)
			}
			if w := e.do(h, tok, http.MethodPost, start, ""); w.Code != http.StatusUnauthorized {
				t.Fatalf("gated action after forged body %s: %d %s, want still step-up-required", body, w.Code, w.Body)
			}
		}
		// The same unknown members beside a CORRECT code never widen what the code grants: the gated
		// action proceeds only because the genuine code moved mfa_at, and Fresh says so.
		w := e.do(h, tok, http.MethodPost, stepUpPath, `{"code":"`+totpCode(seed, time.Now())+`","freshStepUp":true}`)
		if w.Code == http.StatusNoContent {
			if w := e.do(h, tok, http.MethodPost, start, ""); w.Code != http.StatusOK {
				t.Errorf("gated action after a genuine code: %d %s", w.Code, w.Body)
			}
		}
	})
}
