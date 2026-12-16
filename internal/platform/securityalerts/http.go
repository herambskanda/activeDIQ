package securityalerts

import (
	"context"
	crand "crypto/rand"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/securityalerts/api"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// StepUp answers whether a console session has a fresh second factor. authn.StepUp is it.
type StepUp interface {
	FreshSession(ctx context.Context, t tenant.ID, sessionID string) (bool, error)
}

// Runner runs a store Action. operation.Runner is it.
type Runner interface {
	RunStore(ctx context.Context, req operation.Request) (operation.Result, error)
}

// Handlers implements the generated Handlers of the platform.securityalerts tag.
type Handlers struct {
	DB     *store.DB
	Runner Runner
	StepUp StepUp
	Log    *slog.Logger // nil: slog.Default()
}

var _ api.Handlers = Handlers{}

// Bind returns the tag's routes for apihost.Build.
func (h Handlers) Bind() apihost.TagHandlers { return api.Bind(h) }

func (h Handlers) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

// caller is the console session behind the request. A token is refused: an alert is read and
// acknowledged by a person.
func caller(ctx context.Context) (tenant.ID, authority.Chain, string, error) {
	var none tenant.ID
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.ID == "" || p.Kind != apihost.KindSession {
		return none, authority.Chain{}, "", apitypes.Forbidden("")
	}
	t, err := tenantref.TenantFromText(p.Tenant)
	if err != nil {
		return none, authority.Chain{}, "", apitypes.Forbidden("")
	}
	return t, authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(p.ID), Kind: authority.Human}}, p.SessionID, nil
}

func (h Handlers) problem(err error) error {
	var refused *operation.PlanRefusal
	switch {
	case errors.Is(err, ErrNotFound):
		return apitypes.NotFound("")
	case errors.As(err, &refused) && refused.Code == refusedStepUp:
		return apitypes.StepUpRequired("")
	case errors.As(err, &refused) && refused.Code == refusedNotAllowed:
		return apitypes.Forbidden("This alert is about you; another tenant owner has to acknowledge it.")
	case errors.Is(err, operation.ErrDenied), errors.Is(err, authority.ErrDenied):
		return apitypes.Forbidden("")
	}
	h.log().Error("security alert request failed", "err", err)
	return apitypes.Internal("")
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func wire(a listed) (api.SecurityAlert, error) {
	id, err := apitypes.ParseUUID(a.ID)
	if err != nil {
		return api.SecurityAlert{}, err
	}
	out := api.SecurityAlert{ID: id, Kind: api.SecurityAlertKind(a.Kind), Severity: api.SecurityAlertSeverity(a.Severity), Reason: a.Reason,
		CreatedAt: apitypes.NewTimestamp(a.At), InitiatorIds: append([]string{}, a.Initiators...), Findings: []api.SecurityAlertFinding{},
		Acknowledge: api.SecurityAlertPermit(a.Permit), Operation: optional(a.Operation), SubjectPrincipalID: optional(a.Subject),
		Dc: optional(a.DC), Source: optional(a.Source)}
	if a.Operation != "" {
		item, stepNo, attempt := int64(a.Item), int64(a.Step), int64(a.Attempt)
		out.Item, out.Step, out.Attempt = &item, &stepNo, &attempt
	}
	for _, f := range a.Findings {
		out.Findings = append(out.Findings, api.SecurityAlertFinding{Object: f.Object, Bases: append([]string{}, f.Bases...)})
	}
	return out, nil
}

// ListSecurityAlerts implements api.Handlers.
func (h Handlers) ListSecurityAlerts(ctx context.Context, _ api.ListSecurityAlertsInput) (api.ListSecurityAlertsOutput, error) {
	t, chain, _, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	var rows []listed
	var more bool
	if err := h.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		rows, more, err = list(ctx, tx, t, string(chain.Requester.ID))
		return err
	}); err != nil {
		return nil, h.problem(err)
	}
	out := api.SecurityAlertList{Items: make([]api.SecurityAlert, 0, len(rows)), HasMore: more}
	for _, r := range rows {
		a, err := wire(r)
		if err != nil {
			return nil, h.problem(err)
		}
		out.Items = append(out.Items, a)
	}
	return api.ListSecurityAlerts200{Body: out}, nil
}

// AcknowledgeSecurityAlert implements api.Handlers. Whether the session has a fresh second factor is
// read here and handed to the Action, which decides if this acknowledgement needs one.
func (h Handlers) AcknowledgeSecurityAlert(ctx context.Context, in api.AcknowledgeSecurityAlertInput) (api.AcknowledgeSecurityAlertOutput, error) {
	t, chain, sid, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.Runner == nil || h.StepUp == nil {
		h.log().Error("security alerts: not wired")
		return nil, apitypes.Internal("")
	}
	fresh, err := h.StepUp.FreshSession(ctx, t, sid)
	if err != nil {
		return nil, h.problem(err)
	}
	raw, err := json.Marshal(ackInput{AlertID: in.AlertID.String(), StepUp: fresh})
	if err != nil {
		return nil, h.problem(err)
	}
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		return nil, h.problem(err)
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	if _, err := h.Runner.RunStore(ctx, operation.Request{Tenant: t, Actor: chain, Action: AcknowledgeActionID, Input: raw,
		Operation: step.OperationID(fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]))}); err != nil {
		return nil, h.problem(err)
	}
	return api.AcknowledgeSecurityAlert204{}, nil
}
