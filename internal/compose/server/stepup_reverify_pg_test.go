package server

import (
	"context"
	"encoding/base32"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authn"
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
