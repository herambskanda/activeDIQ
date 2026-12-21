package workflow

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/modules/workflow/alerts"
	"github.com/skenzeriq/activediq/internal/modules/workflow/api"
	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/platform/apihost"
	"github.com/skenzeriq/activediq/internal/platform/apihost/apitypes"
	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	dbstore "github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The failed-change alert operations (M2d-F1 S6, FR-40, FR-42).

// tenantWideRead says the viewer holds directory.read over the whole tenant. Anything else, including no
// producer, is not.
func (h *Handlers) tenantWideRead(ctx context.Context, tx dbstore.Tx, tid tenant.ID, principal string) (bool, error) {
	if h.Scopes == nil {
		return false, nil
	}
	scope, err := h.Scopes.For(ctx, tx, tid, humanChain(principal), searchkey.DirectoryRead)
	if errors.Is(err, authz.ErrOwnerDead) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("workflow: read scope: %w", err)
	}
	return scope.TenantWide(), nil
}

// requestAlert is the viewer's own alert on a Request, or alerts.ErrNoAlert. The caller has applied the
// party guard.
func (h *Handlers) requestAlert(ctx context.Context, tx dbstore.Tx, tid tenant.ID, v requests.Viewer, requestID string) (*api.RequestAlert, error) {
	a, withheld, err := alerts.ForRequest(ctx, tx, v, requestID, false)
	if err != nil {
		return nil, err
	}
	// The read scope is asked for only when there is an alert with something to disclose.
	wide, err := h.tenantWideRead(ctx, tx, tid, v.Principal)
	if err != nil {
		return nil, err
	}
	if wide {
		if a, withheld, err = alerts.ForRequest(ctx, tx, v, requestID, true); err != nil {
			return nil, err
		}
	}
	out := &api.RequestAlert{Class: api.RequestAlertClass(a.Class), RaisedAt: apitypes.NewTimestamp(a.RaisedAt),
		Acknowledged: a.AcknowledgedAt != nil}
	if !withheld {
		out.Counts = &api.RequestAlertCounts{Failed: int64(a.Counts.Failed), Total: int64(a.Counts.Total)}
	}
	return out, nil
}

// AcknowledgeRequestAlert implements api.Handlers. The account is the session's; the party guard comes first.
func (h *Handlers) AcknowledgeRequestAlert(ctx context.Context, in api.AcknowledgeRequestAlertInput) (api.AcknowledgeRequestAlertOutput, error) {
	tid, v, err := h.viewer(ctx)
	if err != nil {
		return nil, err
	}
	var out *api.RequestAlert
	err = h.read(ctx, tid, "acknowledge alert", func(ctx context.Context, tx dbstore.Tx) error {
		r, err := party(ctx, tx, v, in.RequestID)
		if err != nil {
			return err
		}
		err = alerts.Acknowledge(ctx, tx, h.Audit, rand.Text(), v, r.ID)
		if err == nil {
			out, err = h.requestAlert(ctx, tx, tid, v, r.ID)
		}
		if errors.Is(err, alerts.ErrNoAlert) {
			return apitypes.NotFound("no alert on this request")
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return api.AcknowledgeRequestAlert200{Body: *out}, nil
}

// alertAdmin is the viewer of the alert settings: the route asks for workflow.admin and so does this.
func (h *Handlers) alertAdmin(ctx context.Context) (tenant.ID, requests.Viewer, error) {
	tid, v, err := h.viewer(ctx)
	if err == nil && !v.Admin {
		err = apitypes.Forbidden("")
	}
	return tid, v, err
}

func alertSettings(ctx context.Context, tx dbstore.Tx, tid tenant.ID) (api.WorkflowAlertSettings, error) {
	var out api.WorkflowAlertSettings
	s, err := alerts.ReadSettings(ctx, tx, tid.String())
	if err != nil {
		return out, err
	}
	out.AlertsEnabled, out.NotifyAdmins, out.EmailEnabled = s.AlertsEnabled, s.NotifyAdmins, s.EmailEnabled
	c, err := alerts.LastChange(ctx, tx, tid.String())
	if err != nil || c == nil {
		return out, err
	}
	names, err := authn.DisplayNames(ctx, tx, tid, []string{c.By})
	if err != nil {
		return out, err
	}
	actor, err := person(c.By, names)
	if err != nil {
		return out, err
	}
	out.LastChange = &api.WorkflowAlertSettingsChange{At: apitypes.NewTimestamp(c.At),
		ActorAccountID: actor.AccountID, ActorDisplayName: actor.DisplayName, Reduced: c.Reduced}
	return out, nil
}

// GetWorkflowAlertSettings implements api.Handlers.
func (h *Handlers) GetWorkflowAlertSettings(ctx context.Context, _ api.GetWorkflowAlertSettingsInput) (api.GetWorkflowAlertSettingsOutput, error) {
	tid, _, err := h.alertAdmin(ctx)
	if err != nil {
		return nil, err
	}
	var out api.WorkflowAlertSettings
	err = h.read(ctx, tid, "read alert settings", func(ctx context.Context, tx dbstore.Tx) error {
		out, err = alertSettings(ctx, tx, tid)
		return err
	})
	if err != nil {
		return nil, err
	}
	return api.GetWorkflowAlertSettings200{Body: out}, nil
}

// SetWorkflowAlertSettings implements api.Handlers. A change that tells fewer people needs a fresh step-up.
func (h *Handlers) SetWorkflowAlertSettings(ctx context.Context, in api.SetWorkflowAlertSettingsInput) (api.SetWorkflowAlertSettingsOutput, error) {
	tid, v, err := h.alertAdmin(ctx)
	if err != nil {
		return nil, err
	}
	if h.Audit == nil {
		return nil, h.fail("set alert settings", errors.New("no audit sink"))
	}
	fresh := false
	if h.FreshStepUp != nil {
		p, _ := apihost.PrincipalFrom(ctx)
		if fresh, err = h.FreshStepUp(ctx, tid, p.SessionID); err != nil {
			return nil, h.fail("check step-up", err)
		}
	}
	next := alerts.Settings{AlertsEnabled: in.Body.AlertsEnabled, NotifyAdmins: in.Body.NotifyAdmins, EmailEnabled: in.Body.EmailEnabled}
	var out api.WorkflowAlertSettings
	err = h.read(ctx, tid, "set alert settings", func(ctx context.Context, tx dbstore.Tx) error {
		err := alerts.SetSettings(ctx, tx, h.Audit, h.AlertNotice, rand.Text(), tid.String(), v.Principal, next, fresh)
		if errors.Is(err, alerts.ErrStepUp) {
			return coded(apitypes.Forbidden("telling fewer people needs a fresh step-up"), apitypes.InBody, "", "step_up_required")
		}
		if err != nil {
			return err
		}
		out, err = alertSettings(ctx, tx, tid)
		return err
	})
	if err != nil {
		return nil, err
	}
	return api.SetWorkflowAlertSettings200{Body: out}, nil
}
