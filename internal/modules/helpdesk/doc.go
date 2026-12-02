// Package helpdesk is the server module for the help desk's caller verification (ENH-09, ADM-136;
// spec knowledge/product/specs/enh-09-otp-and-totp-enrolment.md, DM-38). A technician with no AD rights
// issues a one-time code to a contact factor the directory already holds for the caller, types in what the
// caller reads back, and a verified challenge then satisfies the StepUp requirement of the reset and unlock
// Actions in place of the technician's own MFA (TM-D16): it is the caller, not the technician, who is being
// proved.
//
// Verifier (verifier.go) is the engine: Issue sends on a user act only, Verify charges every attempt
// before it looks at the code, Authorise consumes a verified challenge once for one operation, and the
// Grant it returns binds to an operation.Request (grant.go): one operation, one target and the set of Actions that operation runs (reset, unlock, or both), spent once. Every limit lives in PostgreSQL (migration
// 0079), never in memory, so all nodes share it. The module owns helpdesk_caller_verifications and
// nothing else; it reads the caller's destination and the technician's authority through ports
// (ports.go) and never builds an LDAP filter, DN or message string from caller input.
//
// The ports have implementations over narrower seams (T-2143): NewDestinations over a live AccountSource
// (one uniform ErrNoDestination), NewAuthorizer over a ScopeCheck and Identities, NewSender over a
// Transport (NewMailTransport: TLS-only relay), NewMACKey over a DEKSource (HKDF of the tenant DEK, 32
// bytes, never stored). NewVerifier refuses a Config with any port nil. The production adapters of those
// seams (live.go, T-2147) are built in Register from the kernel services of platform.Deps and
// directory.Services (connector read, inventory, RBAC, tenant key, mail sender, shared limiter store): the
// composition root names no module (ADR-0015 D3). With a service unwired the module mounts nothing.
//
// Handlers (handlers.go, contract api/openapi/modules/helpdesk.yaml) are the HTTP edge: POST only, CSRF through apihost,
// idempotent through IssueOnce and VerifyOnce (idempotency.go), one uniform refusal per route padded to RefusalFloor, and
// per-session and per-IP limits on top of the engine's. The Module (module.go) is in modules.gen.go and contributes the
// verify permission, the two routes and the request-key retention job (purge.go: helpdesk.request_keys.purge,
// keys honoured 24 hours, purged hourly). The sheet is a follow-up.
//
// The totp factor sends nothing: Issue opens a challenge with no code and Verify asks the TOTPVerifier port,
// whose gate (authn.CallerTOTP) admits only an active factor with notice_state = 'sent' and cooling_off_until
// passed. A factor that fails the gate is refused with no code evaluated and no attempt charged (AC-ENR-10,
// AC-ENR-11), and a TOTP can never authorise the reset of that same TOTP (AC-ENR-7).
package helpdesk
