package reports

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/skenzeriq/activediq/internal/modules/reports/run"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
)

// The Action, its permission and its audit kind (reports.md §11, spec §8.1, row B15). No built-in role holds
// the permission; a tenant grants it deliberately.
const (
	SetRetentionActionID operation.ActionID = "reports.retention.set"
	PermSetRetention     authz.Permission   = "reports.retention.set"
	AuditRetentionSet    audit.Kind         = "reports.retention.set"

	// TargetClassSettings is the class of the target the permission is checked at: the tenant's report settings.
	TargetClassSettings = "report_settings"
)

// RetentionInput is the number of days a finished run's result and its exports are kept (1 to 30).
type RetentionInput struct {
	Days int `json:"days"`
}

type retentionPayload struct {
	BeforeDays  int    `json:"beforeDays"`
	AfterDays   int    `json:"afterDays"`
	FromVersion int    `json:"fromVersion"`
	Tenant      string `json:"tenant"`
}

// RetentionOutcome is the version written.
type RetentionOutcome struct {
	Version int `json:"version"`
}

// SetRetention builds the reports.retention.set Action. Plan is the preview and refuses a value outside
// 1 to 30 days, so nothing out of range reaches Apply. The new value governs runs and exports that finish
// afterwards: results already stored keep the expiry they were given, so an undo cannot make a stored
// result reappear or vanish early.
func SetRetention() (operation.Action, error) {
	var st run.SettingsStore
	return operation.Define(operation.Typed[RetentionInput, retentionPayload, RetentionOutcome]{
		Descriptor: operation.Descriptor{
			ID: SetRetentionActionID, Version: 1, Permission: PermSetRetention, ScopeClass: authz.ScopeTenant,
			Input:  "#/components/schemas/ReportRetentionSet",
			Target: operation.TargetStore, TargetClass: TargetClassSettings, Reversibility: operation.Reversible, AuditKind: AuditRetentionSet,
		},
		Plan: func(ctx context.Context, pc operation.PlanContext, in RetentionInput) ([]operation.TypedStep[retentionPayload], error) {
			if err := run.ValidateRetentionDays(in.Days); err != nil {
				return nil, fmt.Errorf("%w: %s", operation.ErrInvalid, err.Error())
			}
			cur, err := st.Get(ctx, pc.Tx)
			if err != nil {
				return nil, err
			}
			var tid string
			if err := pc.Tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&tid); err != nil || tid == "" {
				return nil, errors.New("reports: no tenant context")
			}
			var diff []operation.Change
			if cur.RetentionDays != in.Days {
				diff = []operation.Change{{Attribute: "retention_days", Before: []string{strconv.Itoa(cur.RetentionDays)}, After: []string{strconv.Itoa(in.Days)}}}
			}
			return []operation.TypedStep[retentionPayload]{{
				Plan: operation.StepPlan{
					Target:              authority.TargetRef{GUID: tid, Class: TargetClassSettings},
					Kind:                string(SetRetentionActionID),
					Diff:                diff,
					Preconditions:       []string{"settings_version=" + strconv.Itoa(cur.Version)},
					Reversibility:       operation.Reversible,
					ReversibilityReason: "the previous days are restored by the same Action; results already stored keep the expiry they were given",
				},
				Payload: retentionPayload{BeforeDays: cur.RetentionDays, AfterDays: in.Days, FromVersion: cur.Version, Tenant: tid},
			}}, nil
		},
		Apply: func(ctx context.Context, s step.Step, p operation.TypedStep[retentionPayload]) (RetentionOutcome, error) {
			got, err := st.SetRetention(ctx, s, p.Payload.AfterDays, p.Payload.FromVersion)
			switch {
			case errors.Is(err, run.ErrSettingsStale):
				return RetentionOutcome{}, fmt.Errorf("%w: report settings", operation.ErrStaleState)
			case errors.Is(err, run.ErrRetentionRange):
				return RetentionOutcome{}, fmt.Errorf("%w: %s", operation.ErrInvalid, err.Error())
			case err != nil:
				return RetentionOutcome{}, err
			}
			return RetentionOutcome{Version: got.Version}, nil
		},
		Verify: func(ctx context.Context, s step.Step, p operation.TypedStep[retentionPayload], _ RetentionOutcome) (operation.Verdict, error) {
			now, err := st.Get(ctx, s.Tx())
			if err != nil {
				return operation.Verdict{}, err
			}
			if now.RetentionDays != p.Payload.AfterDays || now.Version != p.Payload.FromVersion+1 {
				return operation.Verdict{Reason: "settings_not_as_applied"}, nil
			}
			return operation.Verdict{OK: true}, nil
		},
		Inverse: func(p operation.TypedStep[retentionPayload], _ RetentionOutcome) (RetentionInput, error) {
			return RetentionInput{Days: p.Payload.BeforeDays}, nil
		},
	})
}
