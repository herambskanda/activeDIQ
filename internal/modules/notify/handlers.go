package notify

import (
	"context"
	crand "crypto/rand"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"

	"github.com/skenzeriq/activediq/internal/modules/notify/api"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Handlers implements the generated Handlers of the notify tag. It holds no domain logic: it turns the
// request into a notify.settings.update submission and the kernel's answer into a response. Planning,
// authorisation, the step-up check, audit and the write are the Action's and the runner's.
type Handlers struct {
	DB     *store.DB // the settings read; nil refuses it
	Runner *operation.Runner
	StepUp StepUp       // required: the handler asks it itself; nil refuses every call
	Log    *slog.Logger // nil: slog.Default()
}

// StepUp reports whether the console session passed MFA inside the tenant's window (TM-D30 SX-7).
// The handler asks it directly so the kernel's step-up gate does not rest on the policy row alone.
type StepUp interface {
	Fresh(ctx context.Context, tid tenant.ID, sessionID string) (bool, error)
}

var _ api.Handlers = (*Handlers)(nil)

// Bind mounts the handlers.
func (h *Handlers) Bind() apihost.TagHandlers { return api.Bind(h) }

func (h *Handlers) log() *slog.Logger {
	if h.Log != nil {
		return h.Log
	}
	return slog.Default()
}

// caller derives who asks from the authenticated principal. notify.settings.update is a control-plane
// permission, personal to an account (authz.NeverCrosses): only a console session is accepted, never a
// token. The session handle is returned for the handler's own step-up check.
func caller(ctx context.Context) (tenant.ID, authority.Chain, string, error) {
	var none tenant.ID
	p, ok := apihost.PrincipalFrom(ctx)
	if !ok || p.ID == "" || p.Kind != apihost.KindSession || p.SessionID == "" {
		return none, authority.Chain{}, "", apitypes.Forbidden("")
	}
	tid, err := tenantref.TenantFromText(p.Tenant)
	if err != nil {
		return none, authority.Chain{}, "", apitypes.Forbidden("")
	}
	c := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(p.ID), Kind: authority.Human}}
	if err := c.Validate(); err != nil {
		return none, authority.Chain{}, "", apitypes.Forbidden("")
	}
	return tid, c, p.SessionID, nil
}

func newOperationID() string {
	var b [16]byte
	if _, err := crand.Read(b[:]); err != nil {
		panic("notify: no entropy: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// UpdateNotifySettings implements api.Handlers.
func (h *Handlers) UpdateNotifySettings(ctx context.Context, in api.UpdateNotifySettingsInput) (api.UpdateNotifySettingsOutput, error) {
	tid, chain, sid, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.Runner == nil {
		h.log().Error("notify: no operation runner wired")
		return nil, apitypes.Internal("")
	}
	// Fail closed: no port, an error or a stale session all refuse before the Action is submitted.
	if h.StepUp == nil {
		h.log().Error("notify: no step-up checker wired")
		return nil, apitypes.Internal("")
	}
	fresh, err := h.StepUp.Fresh(ctx, tid, sid)
	if err != nil {
		h.log().Error("notify: step-up check failed", "err", err)
		return nil, apitypes.Internal("")
	}
	if !fresh {
		return nil, apitypes.StepUpRequired("")
	}
	si := SettingsInput{AllowedDomains: in.Body.AllowedDomains}
	if si.AllowedDomains == nil {
		si.AllowedDomains = []string{}
	}
	if r := in.Body.Relay; r != nil {
		ri := &RelayInput{Host: r.Host, Security: string(r.Security), From: r.From}
		if r.Port != nil {
			ri.Port = int(*r.Port)
		}
		if r.PlaintextOptIn != nil {
			ri.PlaintextOptIn = *r.PlaintextOptIn
		}
		si.Relay = ri
	}
	raw, err := jsonv2.Marshal(si)
	if err != nil {
		return nil, apitypes.Internal("")
	}
	opID := newOperationID()
	res, err := h.Runner.RunStore(ctx, operation.Request{
		Tenant: tid, Actor: chain, Action: UpdateSettingsActionID, Input: raw,
		Operation: step.OperationID(opID), FreshStepUp: true,
	})
	if err != nil {
		return nil, h.problem(err)
	}
	if len(res.Steps) != 1 {
		h.log().Error("notify: settings update returned no step")
		return nil, apitypes.Internal("")
	}
	var out SettingsOutcome
	if err := jsonv2.Unmarshal(res.Steps[0].Outcome.Payload, &out); err != nil || out.Version < 1 {
		h.log().Error("notify: settings update returned no version")
		return nil, apitypes.Internal("")
	}
	return api.UpdateNotifySettings200{Body: api.NotifySettingsResult{Version: int64(out.Version)}, ActiveDiqOperationID: opID}, nil
}

// problem maps a runner error to its Problem. No message carries a request value or the text of the
// underlying error.
func (h *Handlers) problem(err error) error {
	switch {
	case errors.Is(err, operation.ErrInvalid):
		return apitypes.Validation("the mail settings were refused")
	case errors.Is(err, operation.ErrStaleState):
		return apitypes.Conflict("the mail settings changed while this request ran; read them again and retry")
	case errors.Is(err, operation.ErrDenied):
		return apitypes.Forbidden("")
	}
	h.log().Error("notify: settings update failed", "err", err)
	return apitypes.Internal("")
}

// GetNotifySettings implements api.Handlers. The route's permission notify.settings.read is checked by the
// host; like the write it is personal to an account, so only a console session is accepted. The read runs in
// the principal's tenant transaction. No relay credential is held, so passwordSet is false and there is no
// user name.
func (h *Handlers) GetNotifySettings(ctx context.Context, _ api.GetNotifySettingsInput) (api.GetNotifySettingsOutput, error) {
	tid, _, _, err := caller(ctx)
	if err != nil {
		return nil, err
	}
	if h.DB == nil {
		h.log().Error("notify: no store wired")
		return nil, apitypes.Internal("")
	}
	var cur settings.Settings
	if err := h.DB.WithTenant(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		var err error
		cur, err = (settings.Store{}).Get(ctx, tx)
		return err
	}); err != nil {
		h.log().Error("notify: reading the mail settings failed", "err", err)
		return nil, apitypes.Internal("")
	}
	v := viewOf(cur)
	out := api.NotifySettings{AllowedDomains: v.AllowedDomains}
	if r := v.Relay; r != nil {
		out.Relay = &api.NotifyRelayView{Host: r.Host, Port: int64(r.Port), Security: api.NotifyRelayViewSecurity(r.Security),
			From: r.From, PlaintextOptIn: r.PlaintextOptIn}
	}
	return api.GetNotifySettings200{Body: out}, nil
}
