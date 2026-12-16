package workflow

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/modules/workflow/settings"
	"github.com/skenzeriq/activediq/internal/modules/workflow/store"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// kindDrained is the audit kind of one Request ended by switching approvals off.
const kindDrained audit.Kind = "workflow.request.drained"

// switchGate supplies the permission answer the handler already has and the session's step-up.
type switchGate struct {
	h       *Handlers
	admin   bool
	session string
}

func (g switchGate) HasWorkflowAdmin(context.Context, settings.Actor) (bool, error) {
	return g.admin, nil
}

// FreshSession refuses when there is no step-up port.
func (g switchGate) FreshSession(ctx context.Context, a settings.Actor) error {
	if g.h.FreshStepUp == nil {
		return settings.ErrStepUpRequired
	}
	fresh, err := g.h.FreshStepUp(ctx, a.Tenant, g.session)
	if err != nil {
		return err
	}
	if !fresh {
		return settings.ErrStepUpRequired
	}
	return nil
}

// expireRequest is the drain's way into the kernel (K5). The Request id is the operation's
// request_ref; a mismatch is refused by the kernel and rolls the whole switch-off back. The kernel
// rejects the Operation and tells no one, so the Request is moved to rejected here, in the same
// transaction, with one audit event naming the person who switched. A refused expiry
// (ErrExpireNotAwait: already queued) leaves the Request as it is.
func (h *Handlers) expireRequest(tid tenant.ID, principal string) store.ExpireFunc {
	return func(ctx context.Context, tx dbstore.Tx, requestID, reason string) error {
		const q = `SELECT operation_id::text, version, stage FROM public.workflow_requests WHERE tenant_id = $1::uuid AND id = $2::uuid`
		var op string
		var version, stage int
		if err := tx.QueryRow(ctx, q, tid.String(), requestID).Scan(&op, &version, &stage); err != nil {
			return fmt.Errorf("workflow: read operation of request: %w", err)
		}
		if err := h.Runner.ExpireRequestTx(ctx, tx, tid, operation.Expiry{Operation: op,
			ExpireCall: operation.ExpireCall{Reason: operation.ExpireReason(reason), RequestRef: requestID}}); err != nil {
			return err
		}
		if err := store.MoveTo(ctx, tx, tid.String(), store.Move{ID: requestID, Version: version,
			To: requests.StateRejected, EndReason: reason, Stage: stage}); err != nil {
			return err
		}
		return h.Audit.Append(ctx, tx, audit.Event{ID: rand.Text(), At: time.Now().UTC(), Kind: kindDrained,
			Actor:  authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(principal), Kind: authority.Human}},
			Target: authority.TargetRef{GUID: requestID, Class: "workflow_request"}, Component: "workflow", Outcome: audit.Success,
			// Keys are in increasing order.
			Details: []chain.Detail{{Key: "endReason", Value: reason}, {Key: "state", Value: string(requests.StateRejected)}}})
	}
}

func (h *Handlers) auditSwitch(ctx context.Context, tx dbstore.Tx, e settings.Event) error {
	return h.Audit.Append(ctx, tx, audit.Event{ID: rand.Text(), At: time.Now().UTC(), Kind: audit.Kind(e.Kind),
		Actor:  authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(e.Actor.Principal), Kind: authority.Human}},
		Target: authority.TargetRef{GUID: e.Actor.Tenant.String(), Class: rbac.TargetClassTenant}, Component: "workflow", Outcome: audit.Success,
		// Keys are in increasing order.
		Details: []chain.Detail{{Key: "after.enabled", Value: strconv.FormatBool(e.To)},
			{Key: "before.enabled", Value: strconv.FormatBool(e.From)}, {Key: "drained", Value: strconv.Itoa(e.Drained)}}})
}

// auditSwitchRefused records a change refused for want of a fresh step-up, in its own transaction.
func (h *Handlers) auditSwitchRefused(ctx context.Context, tid tenant.ID, principal string, want bool) error {
	return h.DB.WithTenant(ctx, tid, func(ctx context.Context, tx dbstore.Tx) error {
		return h.Audit.Append(ctx, tx, audit.Event{ID: rand.Text(), At: time.Now().UTC(), Kind: settings.AuditKind,
			Actor:  authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(principal), Kind: authority.Human}},
			Target: authority.TargetRef{GUID: tid.String(), Class: rbac.TargetClassTenant}, Component: "workflow",
			Outcome: audit.Denied, Reason: "step_up_required",
			Details: []chain.Detail{{Key: "after.enabled", Value: strconv.FormatBool(want)}}})
	})
}

// SetWorkflowEnabled implements api.Handlers. It answers whatever the switch says. It is a direct
// audited write, never an Action; the step-up is needed in both directions.
func (h *Handlers) SetWorkflowEnabled(ctx context.Context, in api.SetWorkflowEnabledInput) (api.SetWorkflowEnabledOutput, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	if h.Audit == nil || h.Runner == nil {
		return nil, h.fail("set switch", errors.New("no audit sink or runner"))
	}
	p, _ := apihost.PrincipalFrom(ctx)
	gate := switchGate{h: h, admin: v.Admin, session: p.SessionID}
	_, err = settings.SetWorkflowEnabled(ctx, settings.Deps{Auth: gate, StepUp: gate,
		Store: store.SettingsStore{DB: h.DB, Expire: h.expireRequest(tid, v.Principal), Audit: h.auditSwitch}},
		settings.Actor{Tenant: tid, Principal: v.Principal, Session: p.SessionID}, in.Body.Enabled)
	switch {
	case errors.Is(err, settings.ErrForbidden), errors.Is(err, requests.ErrForbidden):
		return nil, apitypes.Forbidden("")
	case errors.Is(err, settings.ErrStepUpRequired):
		if aerr := h.auditSwitchRefused(ctx, tid, v.Principal, in.Body.Enabled); aerr != nil {
			return nil, h.fail("audit refused switch", aerr)
		}
		return nil, coded(apitypes.Forbidden("this change needs a fresh step-up"), apitypes.InBody, "", "step_up_required")
	case err != nil:
		return nil, h.fail("set switch", err)
	}
	now, err := h.GetWorkflowSettings(ctx, api.GetWorkflowSettingsInput{})
	if err != nil {
		return nil, err
	}
	got, ok := now.(api.GetWorkflowSettings200)
	if !ok {
		return nil, h.fail("set switch", errors.New("unexpected settings response"))
	}
	return api.SetWorkflowEnabled200{Body: got.Body}, nil
}
