package securityalerts

import (
	"context"
	"fmt"
	"strconv"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The acknowledge Action, its permissions and audit kind.
const (
	AcknowledgeActionID operation.ActionID = "security.alert.acknowledge"
	PermRead            authz.Permission   = "security.alerts.read"
	PermAcknowledge     authz.Permission   = "security.alerts.ack"
	AuditAcknowledged   audit.Kind         = "security.alert.acknowledged"

	// TargetClass is the class of the alert the permission is checked at.
	TargetClass = "security_alert"

	// The refusal codes of the Plan.
	refusedNotAllowed = "alert_about_you"
	refusedStepUp     = "step_up_required"
)

// ackInput is built by the handler only: StepUp is the session's fresh second factor, never the caller's word.
type ackInput struct {
	AlertID string `json:"alertId"`
	StepUp  bool   `json:"stepUp"`
}

type ackPayload struct {
	Tenant    string `json:"tenant"`
	AlertID   string `json:"alertId"`
	Principal string `json:"principal"`
	StepUp    bool   `json:"stepUp"`
}

// check applies the acknowledge rule on live owners, in Plan and again in the apply transaction.
func check(ctx context.Context, tx store.Tx, t tenant.ID, p ackPayload) error {
	a, err := find(ctx, tx, t, p.AlertID)
	if err != nil {
		return err
	}
	owners, err := rbac.Owners{}.TenantOwners(ctx, tx, t)
	if err != nil {
		return err
	}
	target := authority.TargetRef{GUID: p.AlertID, Class: TargetClass}
	switch permit(a, p.Principal, owners) {
	case Allowed:
		return nil
	case NeedsStepUp:
		if p.StepUp {
			return nil
		}
		return &operation.PlanRefusal{Code: refusedStepUp, Target: target}
	}
	return &operation.PlanRefusal{Code: refusedNotAllowed, Target: target}
}

// Acknowledge builds the security.alert.acknowledge Action.
func Acknowledge() (operation.Action, error) {
	return operation.Define(operation.Typed[ackInput, ackPayload, struct{}]{
		Descriptor: operation.Descriptor{
			ID: AcknowledgeActionID, Version: 1, Permission: PermAcknowledge, ScopeClass: authz.ScopeTenant,
			Input:  "#/components/schemas/SecurityAlertAcknowledgement",
			Target: operation.TargetStore, Reversibility: operation.Irreversible, AuditKind: AuditAcknowledged, ControlPlane: true,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in ackInput) ([]operation.TypedStep[ackPayload], error) {
			if !operation.IsGUID(in.AlertID) {
				return nil, ErrNotFound
			}
			p := ackPayload{Tenant: pc.Tenant.String(), AlertID: in.AlertID, Principal: string(pc.Actor.Requester.ID), StepUp: in.StepUp}
			if err := check(ctx, pc.Tx, pc.Tenant, p); err != nil {
				return nil, err
			}
			return []operation.TypedStep[ackPayload]{{
				Plan: operation.StepPlan{
					Target: authority.TargetRef{GUID: in.AlertID, Class: TargetClass},
					Kind:   string(AcknowledgeActionID),
					Diff: []operation.Change{
						{Attribute: "acknowledged_by", After: []string{p.Principal}},
						{Attribute: "step_up", After: []string{strconv.FormatBool(p.StepUp)}},
					},
					Reversibility:       operation.Irreversible,
					ReversibilityReason: "an acknowledgement is part of the record and is never deleted",
				},
				Payload: p,
			}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[ackPayload]) (struct{}, error) {
			t, err := tenant.Parse(p.Payload.Tenant)
			if err != nil {
				return struct{}{}, fmt.Errorf("%w: tenant", operation.ErrInvalid)
			}
			if err := check(ctx, s.Tx(), t, p.Payload); err != nil {
				return struct{}{}, err
			}
			if _, err := s.Tx().Exec(ctx, `INSERT INTO public.security_alert_acks (tenant_id, alert_id, principal_id, step_up)
VALUES ($1::uuid, $2::uuid, $3, $4) ON CONFLICT (tenant_id, alert_id, principal_id) DO NOTHING`,
				p.Payload.Tenant, p.Payload.AlertID, p.Payload.Principal, p.Payload.StepUp); err != nil {
				return struct{}{}, fmt.Errorf("securityalerts: acknowledging: %w", err)
			}
			return struct{}{}, nil
		},
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[ackPayload], _ struct{}) (operation.Verdict, error) {
			var n int
			if err := s.Tx().QueryRow(ctx, `SELECT count(*) FROM public.security_alert_acks
WHERE tenant_id = $1::uuid AND alert_id = $2::uuid AND principal_id = $3`, p.Payload.Tenant, p.Payload.AlertID, p.Payload.Principal).Scan(&n); err != nil {
				return operation.Verdict{}, err
			}
			if n != 1 {
				return operation.Verdict{Reason: "acknowledgement_not_stored"}, nil
			}
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(operation.TypedStep[ackPayload], struct{}) (ackInput, error) {
			return ackInput{}, operation.ErrIrreversible
		},
	})
}
