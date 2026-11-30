package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/httpx/authnhttp"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

const logoutPath = "/api/v1/auth/logout"

// secondAccountSession opens a session for a second, active account of the same tenant.
func (e *chainEnv) secondAccountSession(t *testing.T) authn.Token {
	t.Helper()
	ctx := context.Background()
	accts, err := authn.NewAccounts(e.db, e.sess, rbac.Owners{})
	if err != nil {
		t.Fatal(err)
	}
	a, err := accts.Create(ctx, authn.NewAccount{Tenant: e.ten, Kind: authn.KindLocal, DisplayName: "other", CreatedBy: "system"})
	if err != nil {
		t.Fatal(err)
	}
	sys := authority.Chain{Requester: authority.Principal{ID: "system", Kind: authority.System}}
	if _, err := accts.SetState(ctx, e.ten, a.ID, authn.AccountActive, sys); err != nil {
		t.Fatal(err)
	}
	ep, err := e.sess.Epoch(ctx, e.ten, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	res, err := e.sess.Create(ctx, authn.CreateInput{Tenant: e.ten, Account: a.ID, Methods: []string{"password"},
		ClientIP: netip.MustParseAddr("192.0.2.8"), Epoch: ep})
	if err != nil {
		t.Fatal(err)
	}
	return res.Token
}

func (e *chainEnv) live(t *testing.T, tok authn.Token) bool {
	t.Helper()
	_, err := e.sess.Lookup(context.Background(), tok)
	return err == nil
}

// T-2548 AC1 and AC2: sign-out answers 204, ends the session, clears the cookie, and the old cookie is
// then refused everywhere.
func TestSignOutEndsTheSessionAndClearsTheCookie(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t)
		now := time.Now().UTC()
		tok := e.signIn(t, &now)

		w := e.post(h, tok, logoutPath, authnhttp.CSRFValue(tok))
		if w.Code != http.StatusNoContent {
			t.Fatalf("POST /auth/logout: %d %s", w.Code, w.Body)
		}
		sc := w.Header().Get("Set-Cookie")
		if !strings.Contains(sc, authnhttp.CookieName+"=;") || !strings.Contains(sc, "Max-Age=0") {
			t.Errorf("Set-Cookie = %q, want the session cookie cleared", sc)
		}
		if e.live(t, tok) {
			t.Error("the session is still live after sign-out")
		}
		if w := getCSRF(h, authnhttp.SessionCookie(tok, time.Hour)); w.Code != http.StatusUnauthorized {
			t.Errorf("old cookie on GET /auth/csrf: %d %s", w.Code, w.Body)
		}
		if w := e.post(h, tok, logoutPath, authnhttp.CSRFValue(tok)); w.Code != http.StatusUnauthorized {
			t.Errorf("old cookie on a second sign-out: %d %s", w.Code, w.Body)
		}
	})
}

// T-2548 AC3: without the CSRF header (or with a wrong one) it is refused and the session stays active.
func TestSignOutNeedsTheCSRFHeader(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t)
		now := time.Now().UTC()
		tok := e.signIn(t, &now)

		for name, w := range map[string]*httptest.ResponseRecorder{
			"no header":    e.post(h, tok, logoutPath),
			"wrong header": e.post(h, tok, logoutPath, "not-the-value"),
		} {
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "csrf-failed") {
				t.Errorf("%s: %d %s", name, w.Code, w.Body)
			}
			if w.Header().Get("Set-Cookie") != "" {
				t.Errorf("%s: a refused sign-out set a cookie", name)
			}
		}
		if !e.live(t, tok) {
			t.Error("a refused sign-out ended the session")
		}
	})
}

// T-2548 AC4: no valid session is the 401.
func TestSignOutWithoutASessionIs401(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t)
		r := httptest.NewRequest(http.MethodPost, logoutPath, nil)
		r.RemoteAddr = "203.0.113.7:1"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "/problems/unauthenticated") {
			t.Errorf("no cookie: %d %s", w.Code, w.Body)
		}
	})
}

// T-2548 AC5: only the calling session ends; the account's other sessions and another account's stay live.
func TestSignOutEndsOnlyTheCallersSession(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := chainSetup(t, s)
		h := e.build(t)
		now := time.Now().UTC()
		a1, a2 := e.signIn(t, &now), e.signIn(t, &now)
		other := e.secondAccountSession(t)

		if w := e.post(h, a1, logoutPath, authnhttp.CSRFValue(a1)); w.Code != http.StatusNoContent {
			t.Fatalf("sign-out: %d %s", w.Code, w.Body)
		}
		if e.live(t, a1) {
			t.Error("the signed-out session is live")
		}
		if !e.live(t, a2) || !e.live(t, other) {
			t.Error("sign-out ended a session that was not the caller's")
		}
	})
}
