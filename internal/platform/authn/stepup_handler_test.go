package authn

import (
	"context"
	json "encoding/json/v2"
	"errors"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/api"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// fakeStepUp stands in for *StepUp in handler tests that do not need a database: it records the call
// and returns whatever the test case wants. The success and real-session-refusal paths, which need an
// apihost.Principal in context (an unexported constructor outside the apihost package), are compose-
// level tests against the mounted routes, the same split GetCSRFToken uses (see
// TestGetCSRFTokenThroughTheMountedRoutes).
type fakeStepUp struct {
	calls   int
	session Session
	err     error
}

func (f *fakeStepUp) ReverifySession(ctx context.Context, t tenant.ID, sessionID, account, code string) (Session, error) {
	f.calls++
	return f.session, f.err
}

func reverifyInput(code string) api.ReverifyStepUpInput {
	return api.ReverifyStepUpInput{Body: api.TotpCodeRequest{Code: secret.FromBytes([]byte(code))}}
}

// Only a console session can call this: without a principal in the context (no session, or a token
// principal, which authn.Handlers.ReverifyStepUp also rejects the same way) it is the same 401 as a
// missing session, and the step-up check is never reached. (The 204/403 paths, which need the chain to
// put a session principal in the context, are compose-level: TestReverifyStepUpThroughTheMountedRoutes.)
func Test_reverify_stepup_handler_without_a_principal_is_401(t *testing.T) {
	f := &fakeStepUp{}
	h := Handlers{StepUp: f}
	_, err := h.ReverifyStepUp(context.Background(), reverifyInput("123456"))
	var p *apitypes.Problem
	if !errors.As(err, &p) || p.Status != 401 {
		t.Fatalf("err = %v, want 401", err)
	}
	if f.calls != 0 {
		t.Fatalf("fake called %d times without a session principal", f.calls)
	}
}

// While no StepUp is wired the operation answers 501, so no behaviour is faked (same as every other
// build-pending handler in this package).
func Test_reverify_stepup_handler_unwired_is_501(t *testing.T) {
	_, err := Handlers{}.ReverifyStepUp(context.Background(), reverifyInput("123456"))
	var p *apitypes.Problem
	if !errors.As(err, &p) || p.Status != 501 {
		t.Fatalf("err = %v", err)
	}
}

// AC4: the request carries only a code. A freshness flag or any other forged field is not a member of
// the schema at all, so it cannot reach the handler: strict decoding refuses it before the handler runs.
func Test_reverify_stepup_request_rejects_unknown_member(t *testing.T) {
	var v api.TotpCodeRequest
	if err := json.Unmarshal([]byte(`{"code":"123456","freshStepUp":true}`), &v); err == nil {
		t.Fatal("decoded a request body with an unknown member")
	}
	var ok api.TotpCodeRequest
	if err := json.Unmarshal([]byte(`{"code":"123456"}`), &ok); err != nil {
		t.Fatalf("well-formed body: %v", err)
	}
}
