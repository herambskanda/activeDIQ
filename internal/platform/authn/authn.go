// Package authn serves the sign-in plane operations of the console: the break-glass password step
// (AN-8), the second factor (AN-10), sign-out and the CSRF value. Until the build tickets land every
// handler answers 501 /problems/not-implemented, so the contract, the policy rows and the route set are
// real while no behaviour is faked (threat model section 7.6).
package authn

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/api"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/secret"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// TOTPCookieVerifier is the HTTP-facing shape of the AN-10 TOTP step: it takes the pending cookie's value
// and returns the Set-Cookie lines to send. httpx/authnhttp implements it (authn imports no net/http,
// ADR-0004 A6), so the cookie attributes live in one place.
type TOTPCookieVerifier interface {
	VerifyTOTPCookie(ctx context.Context, pendingCookie, code string, from netip.Addr) (CreateResult, []string, error)
}

// StepUpReverifier is the HTTP-facing shape of step-up re-verification (TM-D16): a TOTP code of the
// caller's own account, checked against the console session the account, tenant and session handle
// name (never a raw token: the session token itself never reaches a handler).
type StepUpReverifier interface {
	ReverifySession(ctx context.Context, t tenant.ID, sessionID, account, code string) (Session, error)
}

// Handlers implements api.Handlers. AN-10 TOTP is real once a SecondFactor is supplied; the other
// operations stay 501 stubs until their build tickets land.
type Handlers struct {
	// Password is AN-8. While nil the operation answers 501, so no behaviour is faked.
	Password     PasswordCookieBeginner
	SecondFactor TOTPCookieVerifier
	WebAuthn     WebAuthnCookieVerifier
	// StepUp is TM-D16. While nil ReverifyStepUp answers 501, so no behaviour is faked.
	StepUp StepUpReverifier
	// Profiles backs the caller's own profile (language). While nil those operations answer 501.
	Profiles ProfileStore
	// Permissions answers GET /auth/session. While nil the operation answers 501.
	Permissions PermissionLister
	// Sessions ends the caller's session on sign-out, with ClearSessionCookie giving the Set-Cookie line
	// that drops the cookie (authnhttp.ClearCookie). While either is nil SignOut answers 501.
	Sessions           SessionRevoker
	ClearSessionCookie func() string
	Log                *slog.Logger
}

// SessionRevoker ends one session by its handle; *Store satisfies it.
type SessionRevoker interface {
	Revoke(ctx context.Context, t tenant.ID, sessionID string, why Reason, by authority.Chain) (bool, error)
}

// PermissionLister names the permissions a session principal holds. compose implements it over the same
// RBAC authorizer that gates every operation, so the list and the gate cannot disagree. It returns names
// only, never scope or grant detail.
type PermissionLister interface {
	HeldPermissions(ctx context.Context, p apihost.Principal) ([]string, error)
}

var _ api.Handlers = Handlers{}

// Bind returns the tag's routes for compose/server to mount (the ADR-0004 A6 shape: h.Bind()).
func (h Handlers) Bind() apihost.TagHandlers { return api.Bind(h) }

// PasswordCookieBeginner is the HTTP-facing shape of AN-8: it takes the submitted credentials and returns
// the Set-Cookie line of the pending sign-in. httpx/authnhttp implements it over LocalCredentials.
type PasswordCookieBeginner interface {
	BeginPasswordCookie(ctx context.Context, username string, password secret.Secret, from netip.Addr) (string, error)
}

// SignInBreakGlassPassword is AN-8. Success sets only the pending cookie (AN-10 follows); every refusal is
// the one 401 of the sign-in plane, with no hint of why.
func (h Handlers) SignInBreakGlassPassword(ctx context.Context, in api.SignInBreakGlassPasswordInput) (api.SignInBreakGlassPasswordOutput, error) {
	if h.Password == nil {
		return nil, apitypes.NotImplemented("")
	}
	from, _ := netip.ParseAddr(in.PeerIP)
	line, err := h.Password.BeginPasswordCookie(ctx, in.Body.Username, in.Body.Password, from)
	if err != nil {
		if errors.Is(err, ErrSignInRefused) {
			if h.Log != nil {
				h.Log.Info("password step refused", "peer_ip", in.PeerIP, "trace_id", apihost.TraceID(ctx))
			}
			return nil, apitypes.SignInFailed("")
		}
		if errors.Is(err, ErrSignInBusy) {
			return nil, apitypes.RateLimited("")
		}
		// A store or key fault fails closed with the same 401 (threat model §7.6 rule 2d).
		if h.Log != nil {
			h.Log.Error("password step failed", "error", err.Error(), "peer_ip", in.PeerIP, "trace_id", apihost.TraceID(ctx))
		}
		return nil, apitypes.SignInFailed("")
	}
	return api.SignInBreakGlassPassword204{SetCookie: line}, nil
}

// WebAuthnCookieVerifier is the HTTP-facing shape of the AN-10 WebAuthn step, like TOTPCookieVerifier:
// both take the pending cookie's value. httpx/authnhttp implements it.
type WebAuthnCookieVerifier interface {
	BeginWebAuthnCookie(ctx context.Context, pendingCookie string) (WebAuthnOptions, error)
	VerifyWebAuthnCookie(ctx context.Context, pendingCookie string, in WebAuthnAssertion, from netip.Addr) (CreateResult, []string, error)
}

// refusedAsSignInFailed maps every way AN-10 can say no to the one uniform 401; anything else is an
// infrastructure fault and goes to the chain, which answers 500 without detail.
func (h Handlers) refusedAsSignInFailed(ctx context.Context, err error, peer string) error {
	if errors.Is(err, ErrPendingInvalid) || errors.Is(err, ErrSecondFactorRefused) {
		if h.Log != nil {
			h.Log.Info("second factor refused", "peer_ip", peer, "trace_id", apihost.TraceID(ctx))
		}
		return apitypes.SignInFailed("")
	}
	return err
}

// CreateWebAuthnSignInChallenge is AN-10 step one for WebAuthn: the request options for the pending
// sign-in the cookie names.
func (h Handlers) CreateWebAuthnSignInChallenge(ctx context.Context, in api.CreateWebAuthnSignInChallengeInput) (api.CreateWebAuthnSignInChallengeOutput, error) {
	if h.WebAuthn == nil {
		return nil, apitypes.NotImplemented("")
	}
	opts, err := h.WebAuthn.BeginWebAuthnCookie(ctx, in.HostAdiqPending.Reveal())
	if err != nil {
		return nil, h.refusedAsSignInFailed(ctx, err, in.PeerIP)
	}
	body := api.WebAuthnChallenge{Challenge: opts.Challenge, RpID: opts.RPID, TimeoutMs: opts.TimeoutMS,
		UserVerification: api.WebAuthnUserVerification(opts.UserVerification), AllowCredentials: []api.WebAuthnCredentialDescriptor{}}
	for _, id := range opts.AllowCredentials {
		body.AllowCredentials = append(body.AllowCredentials, api.WebAuthnCredentialDescriptor{ID: id, Type: api.WebAuthnCredentialTypePublicKey})
	}
	return api.CreateWebAuthnSignInChallenge200{Body: body}, nil
}

// VerifyWebAuthnSignIn is AN-10 step two for WebAuthn. Like VerifyTOTPSignIn, every failure is the same 401.
func (h Handlers) VerifyWebAuthnSignIn(ctx context.Context, in api.VerifyWebAuthnSignInInput) (api.VerifyWebAuthnSignInOutput, error) {
	if h.WebAuthn == nil {
		return nil, apitypes.NotImplemented("")
	}
	a := WebAuthnAssertion{CredentialID: in.Body.CredentialID, AuthenticatorData: in.Body.AuthenticatorData,
		ClientDataJSON: in.Body.ClientDataJSON, Signature: in.Body.Signature}
	if in.Body.UserHandle != nil {
		a.UserHandle = *in.Body.UserHandle
	}
	from, _ := netip.ParseAddr(in.PeerIP)
	_, lines, err := h.WebAuthn.VerifyWebAuthnCookie(ctx, in.HostAdiqPending.Reveal(), a, from)
	if err != nil {
		return nil, h.refusedAsSignInFailed(ctx, err, in.PeerIP)
	}
	return api.VerifyWebAuthnSignIn204{SetCookie: lines}, nil
}

// VerifyTOTPSignIn is AN-10 for TOTP. The pending handle is the cookie and nothing else; every way the
// sign-in can fail (no cookie, a repeated or malformed one, an expired or exhausted pending sign-in, a
// wrong code) is the same 401 as any other sign-in failure, so the answer is no oracle. On success the
// response sets the new session cookie and clears the pending one.
func (h Handlers) VerifyTOTPSignIn(ctx context.Context, in api.VerifyTOTPSignInInput) (api.VerifyTOTPSignInOutput, error) {
	if h.SecondFactor == nil {
		return nil, apitypes.NotImplemented("")
	}
	var code string
	in.Body.Code.Expose(func(b []byte) { code = string(b) })
	// PeerIP is the client address (the TCP peer, or the right-most untrusted X-Forwarded-For hop when the peer is a configured trusted proxy, ACTIVEDIQ_TRUSTED_PROXIES); the zero Addr only when it does not parse.
	from, _ := netip.ParseAddr(in.PeerIP)
	_, lines, err := h.SecondFactor.VerifyTOTPCookie(ctx, in.HostAdiqPending.Reveal(), code, from)
	if err != nil {
		if errors.Is(err, ErrPendingInvalid) || errors.Is(err, ErrSecondFactorRefused) {
			if h.Log != nil {
				h.Log.Info("second factor refused", "peer_ip", in.PeerIP, "trace_id", apihost.TraceID(ctx))
			}
			return nil, apitypes.SignInFailed("")
		}
		return nil, err // an infrastructure fault: the chain answers 500 without detail
	}
	return api.VerifyTOTPSignIn204{SetCookie: lines}, nil
}

// SignOut is POST /auth/logout. It ends the calling session only: the handle comes from the authenticated
// principal, never from the request, so no caller can name another session. The CSRF header is enforced
// by the host before this runs. A session that is already ended is the ordinary 401. Success clears the
// session cookie.
func (h Handlers) SignOut(ctx context.Context, _ api.SignOutInput) (api.SignOutOutput, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.Kind != apihost.KindSession || p.SessionID == "" || p.ID == "" {
		return nil, apitypes.Unauthenticated("")
	}
	if h.Sessions == nil || h.ClearSessionCookie == nil {
		return nil, apitypes.NotImplemented("")
	}
	t, err := tenant.Parse(p.Tenant)
	if err != nil {
		return nil, apitypes.Unauthenticated("")
	}
	ended, err := h.Sessions.Revoke(ctx, t, p.SessionID, ReasonLogout, accountChain(p.ID))
	if err != nil {
		return nil, err // an infrastructure fault: the chain answers 500 without detail
	}
	if !ended {
		return nil, apitypes.Unauthenticated("")
	}
	return api.SignOut204{SetCookie: h.ClearSessionCookie()}, nil
}

// CSRFHeader is the request header the console sends the CSRF value in; it names the header in the
// GET /auth/csrf answer and is the one authnhttp.CSRFHeader checks.
const CSRFHeader = "X-CSRF-Token"

// GetCSRFToken answers the calling session's CSRF value. The Authenticator derived it from the session
// token, which never reaches a handler. Only a cookie session has one: any other principal, or none, is
// the same 401 as a missing session, with no value.
func (Handlers) GetCSRFToken(ctx context.Context, _ api.GetCSRFTokenInput) (api.GetCSRFTokenOutput, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.Kind != apihost.KindSession || p.CSRF == "" {
		return nil, apitypes.Unauthenticated("")
	}
	return api.GetCSRFToken200{Body: api.CsrfValue{Header: CSRFHeader, Value: p.CSRF}}, nil
}

// GetSession answers the permission names the calling cookie session holds, sorted, for the console's
// permission-aware navigation. It is display only: each operation authorises on its own. Only a cookie
// session has an answer; any other principal, or none, is the same 401 as a missing session.
func (h Handlers) GetSession(ctx context.Context, _ api.GetSessionInput) (api.GetSessionOutput, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.Kind != apihost.KindSession {
		return nil, apitypes.Unauthenticated("")
	}
	if h.Permissions == nil {
		return nil, apitypes.NotImplemented("")
	}
	names, err := h.Permissions.HeldPermissions(ctx, p)
	if err != nil {
		return nil, err // an infrastructure fault: the chain answers 500 without detail
	}
	names = slices.Clone(names)
	slices.Sort(names)
	if names == nil {
		names = []string{}
	}
	return api.GetSession200{Body: api.SessionInfo{Permissions: names}}, nil
}

// ReverifyStepUp is the step-up re-verification (TM-D16). Only a console session can call it: any other
// principal, or none, is the same 401 as a missing session. Every refusal below answers the single
// uniform 403 /problems/step-up-refused, so a wrong, replayed or paused code, no enrolled factor and an
// exhausted failure budget are indistinguishable and none names which enrolment matched; a session that
// is revoked or expired is the ordinary 401. Request.FreshStepUp always comes from StepUp.Fresh
// afterwards, never from this response or the request body.
func (h Handlers) ReverifyStepUp(ctx context.Context, in api.ReverifyStepUpInput) (api.ReverifyStepUpOutput, error) {
	if h.StepUp == nil {
		return nil, apitypes.NotImplemented("")
	}
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.Kind != apihost.KindSession || p.SessionID == "" || p.ID == "" {
		return nil, apitypes.Unauthenticated("")
	}
	t, err := tenant.Parse(p.Tenant)
	if err != nil {
		return nil, apitypes.Unauthenticated("")
	}
	var code string
	in.Body.Code.Expose(func(b []byte) { code = string(b) })
	_, err = h.StepUp.ReverifySession(ctx, t, p.SessionID, p.ID, code)
	if err != nil {
		switch {
		case errors.Is(err, ErrStepUpRefused):
			if h.Log != nil {
				h.Log.Info("step-up refused", "trace_id", apihost.TraceID(ctx))
			}
			return nil, apitypes.StepUpRefused("")
		case errors.Is(err, ErrSessionNotFound), errors.Is(err, ErrRevoked), errors.Is(err, ErrExpired):
			return nil, apitypes.Unauthenticated("")
		default:
			return nil, err // an infrastructure fault: the chain answers 500 without detail
		}
	}
	return api.ReverifyStepUp204{}, nil
}

// ProfileStore is what the profile operations need of the account store; *Accounts satisfies it.
type ProfileStore interface {
	Get(ctx context.Context, t tenant.ID, id string) (Account, error)
	SetLanguage(ctx context.Context, t tenant.ID, id, lang string, by authority.Chain) error
}

// session resolves the caller to its own account: only a console session has one, and the account and
// tenant come from the session, never from the request. Anything else is the same 401 as no session.
func (h Handlers) session(ctx context.Context) (tenant.ID, string, error) {
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.Kind != apihost.KindSession || p.ID == "" {
		return tenant.ID{}, "", apitypes.Unauthenticated("")
	}
	t, err := tenantref.TenantFromText(p.Tenant)
	if err != nil {
		return tenant.ID{}, "", apitypes.Unauthenticated("")
	}
	return t, p.ID, nil
}

// GetAccountProfile answers the caller's own profile; language is absent when none is saved.
func (h Handlers) GetAccountProfile(ctx context.Context, _ api.GetAccountProfileInput) (api.GetAccountProfileOutput, error) {
	if h.Profiles == nil {
		return nil, apitypes.NotImplemented("")
	}
	t, id, err := h.session(ctx)
	if err != nil {
		return nil, err
	}
	a, err := h.Profiles.Get(ctx, t, id)
	if errors.Is(err, ErrAccountNotFound) {
		return nil, apitypes.Unauthenticated("")
	}
	if err != nil {
		return nil, err
	}
	uid, err := apitypes.ParseUUID(a.ID)
	if err != nil {
		return nil, err
	}
	body := api.AccountProfile{ID: uid, DisplayName: a.DisplayName}
	if a.Language != "" {
		l := api.LanguageTag(a.Language)
		body.Language = &l
	}
	return api.GetAccountProfile200{Body: body}, nil
}

// SetAccountLanguage sets the caller's own language. A tag that is not a usable BCP 47 tag is a 400.
func (h Handlers) SetAccountLanguage(ctx context.Context, in api.SetAccountLanguageInput) (api.SetAccountLanguageOutput, error) {
	if err := h.writeLanguage(ctx, string(in.Body.Language)); err != nil {
		return nil, err
	}
	return api.SetAccountLanguage204{}, nil
}

// ClearAccountLanguage removes the caller's own language preference.
func (h Handlers) ClearAccountLanguage(ctx context.Context, _ api.ClearAccountLanguageInput) (api.ClearAccountLanguageOutput, error) {
	if err := h.writeLanguage(ctx, ""); err != nil {
		return nil, err
	}
	return api.ClearAccountLanguage204{}, nil
}

func (h Handlers) writeLanguage(ctx context.Context, lang string) error {
	if h.Profiles == nil {
		return apitypes.NotImplemented("")
	}
	t, id, err := h.session(ctx)
	if err != nil {
		return err
	}
	chain := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(id), Kind: authority.Human}}
	switch err := h.Profiles.SetLanguage(ctx, t, id, lang, chain); {
	case err == nil:
		return nil
	case errors.Is(err, ErrInvalidLanguage):
		return apitypes.Validation("language is not a usable BCP 47 language tag")
	case errors.Is(err, ErrAccountNotFound):
		return apitypes.Unauthenticated("")
	default:
		return err
	}
}
