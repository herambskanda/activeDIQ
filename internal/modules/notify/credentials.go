package notify

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// The credentials Action sets the relay's SMTP AUTH identity (DM-82.I1). It is separate from
// notify.settings.update because a secret-input Action requires a secret on every submission (ADR-0005
// rule 9) and its input is never persisted: folding it into the settings update would make every
// allowed-domain edit re-enter the password. It holds the same permission and the same step-up and
// control-plane rules, so whoever may re-point the relay may set its credentials and nobody else.
const (
	SetCredentialsActionID operation.ActionID = "notify.settings.credentials.set"
	AuditCredentialsSet    audit.Kind         = "notify.settings.credentials.set"
)

// CredentialsInput is the plain part of the input: the AUTH user name. The password travels as the
// request's Secret for item 0 (operation.Request.Secrets), stays in memory until settings.Store seals it
// under the tenant data key, and appears in no response, plan, diff or audit event.
type CredentialsInput struct {
	Username string `json:"username"`
}

type credentialsPayload struct {
	Username    string `json:"username"`
	FromVersion int    `json:"fromVersion"`
	Tenant      string `json:"tenant"`
	HadUsername string `json:"hadUsername,omitempty"`
	HadPassword bool   `json:"hadPassword,omitempty"`
}

// CredentialsOutcome is the version written.
type CredentialsOutcome struct {
	Version int `json:"version"`
}

// SetCredentials builds the notify.settings.credentials.set Action. keys is the tenant data-key source
// (Deps.Keys); without it the Action refuses to run.
func SetCredentials(keys settings.DEKSource) (operation.Action, error) {
	st := settings.Store{Keys: keys}
	return operation.Define(operation.Typed[CredentialsInput, credentialsPayload, CredentialsOutcome]{
		Descriptor: operation.Descriptor{
			ID: SetCredentialsActionID, Version: 1, Permission: PermUpdateSettings, ScopeClass: authz.ScopeTenant,
			Input:  "#/components/schemas/NotifyRelayCredentials",
			Target: operation.TargetStore, TargetClass: TargetClassSettings, Reversibility: operation.Irreversible, AuditKind: AuditCredentialsSet,
			StepUp: true, SecretInput: true, ControlPlane: true,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in CredentialsInput) ([]operation.TypedStep[credentialsPayload], error) {
			if err := settings.ValidateUsername(in.Username); err != nil {
				return nil, fmt.Errorf("%w: %s", operation.ErrInvalid, err.Error())
			}
			cur, err := st.Get(ctx, pc.Tx)
			if err != nil {
				return nil, err
			}
			if cur.Relay == nil {
				return nil, fmt.Errorf("%w: configure the relay before its credentials", operation.ErrInvalid)
			}
			if cur.Relay.Security == settings.Plaintext {
				return nil, fmt.Errorf("%w: relay credentials need starttls or tls, never plaintext", operation.ErrInvalid)
			}
			if pc.Tenant.IsZero() {
				return nil, errors.New("notify: no tenant context")
			}
			tid := pc.Tenant.String()
			before := settingsView{Username: cur.Relay.Username, PasswordSet: cur.Relay.PasswordSet}
			after := settingsView{Username: in.Username, PasswordSet: true}
			return []operation.TypedStep[credentialsPayload]{{
				Plan: operation.StepPlan{
					Target: authority.TargetRef{GUID: tid, Class: TargetClassSettings},
					Kind:   string(SetCredentialsActionID),
					// The password is always written, so its change is always listed: a rotation under the
					// same user name must show in the preview and the audit trail.
					Diff:                append(usernameChanges(before, after), passwordChange(before, after)),
					Preconditions:       []string{"settings_version=" + strconv.Itoa(cur.Version)},
					Reversibility:       operation.Irreversible,
					ReversibilityReason: "the previous password is not kept, so it cannot be restored; set the right one, or clear the credentials with notify.settings.update",
				},
				Payload: credentialsPayload{Username: in.Username, FromVersion: cur.Version, Tenant: tid, HadUsername: before.Username, HadPassword: before.PasswordSet},
			}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[credentialsPayload]) (CredentialsOutcome, error) {
			// The plan's tenant (PlanContext.Tenant, the runner's); the store checks the row by app.tenant_id.
			t, err := tenantref.TenantFromText(p.Payload.Tenant)
			if err != nil {
				return CredentialsOutcome{}, fmt.Errorf("%w: no tenant in the plan", operation.ErrInvalid)
			}
			pw := s.Secret()
			got, err := st.SetCredentials(ctx, t, s, p.Payload.Username, pw, p.Payload.FromVersion)
			switch {
			case errors.Is(err, settings.ErrStale):
				return CredentialsOutcome{}, fmt.Errorf("%w: mail settings", operation.ErrStaleState)
			case errors.Is(err, settings.ErrInvalid), errors.Is(err, settings.ErrNoRelay):
				return CredentialsOutcome{}, fmt.Errorf("%w: %s", operation.ErrInvalid, err.Error())
			case err != nil:
				return CredentialsOutcome{}, err
			}
			return CredentialsOutcome{Version: got.Version}, nil
		},
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[credentialsPayload], _ CredentialsOutcome) (operation.Verdict, error) {
			now, err := st.Get(ctx, s.Tx())
			if err != nil {
				return operation.Verdict{}, err
			}
			if now.Relay == nil || now.Relay.Username != p.Payload.Username || !now.Relay.PasswordSet || now.Version != p.Payload.FromVersion+1 {
				return operation.Verdict{Reason: "credentials_not_as_applied"}, nil
			}
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[credentialsPayload], CredentialsOutcome) (CredentialsInput, error) {
			return CredentialsInput{}, operation.ErrIrreversible
		},
	})
}
