package alerts

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// KindSettingsChanged audits an effective settings change, before and after.
const KindSettingsChanged audit.Kind = "workflow.alert_settings.changed"

// Settings are the tenant's alert settings (FR-40). The default, and a missing row, is both on.
type Settings struct {
	AlertsEnabled bool
	NotifyAdmins  bool
}

// Reduces says next tells fewer people than s: such a change needs a fresh step-up.
func (s Settings) Reduces(next Settings) bool {
	return (s.AlertsEnabled && !next.AlertsEnabled) || (s.NotifyAdmins && !next.NotifyAdmins)
}

// ErrStepUp is a reducing change without a fresh step-up.
var ErrStepUp = errors.New("workflow alerts: step-up required")

// ReadSettings reads the tenant's settings.
func ReadSettings(ctx context.Context, tx store.Tx, tenantID string) (Settings, error) {
	s := Settings{AlertsEnabled: true, NotifyAdmins: true}
	err := tx.QueryRow(ctx, `SELECT alerts_enabled, notify_admins FROM public.workflow_alert_settings WHERE tenant_id = $1::uuid`,
		tenantID).Scan(&s.AlertsEnabled, &s.NotifyAdmins)
	if err != nil && !store.IsNoRows(err) {
		return Settings{}, fmt.Errorf("workflow alerts: read settings: %w", err)
	}
	return s, nil
}

// SetSettings writes next in tx: the row locked FOR UPDATE, an unchanged value writes nothing, a reduction
// without stepUp is ErrStepUp, and the change and its audit event commit together. The caller has checked
// workflow.admin and says whether the session's step-up is fresh.
func SetSettings(ctx context.Context, tx store.Tx, sink audit.Sink, eventID, tenantID, account string, next Settings, stepUp bool) error {
	if _, err := tx.Exec(ctx, `INSERT INTO public.workflow_alert_settings (tenant_id) VALUES ($1::uuid) ON CONFLICT (tenant_id) DO NOTHING`,
		tenantID); err != nil {
		return fmt.Errorf("workflow alerts: settings row: %w", err)
	}
	var cur Settings
	if err := tx.QueryRow(ctx, `SELECT alerts_enabled, notify_admins FROM public.workflow_alert_settings WHERE tenant_id = $1::uuid FOR UPDATE`,
		tenantID).Scan(&cur.AlertsEnabled, &cur.NotifyAdmins); err != nil {
		return fmt.Errorf("workflow alerts: lock settings: %w", err)
	}
	if cur == next {
		return nil
	}
	if cur.Reduces(next) && !stepUp {
		return ErrStepUp
	}
	if _, err := tx.Exec(ctx, `UPDATE public.workflow_alert_settings SET alerts_enabled = $2, notify_admins = $3, changed_by = $4, changed_at = now()
  WHERE tenant_id = $1::uuid`, tenantID, next.AlertsEnabled, next.NotifyAdmins, account); err != nil {
		return fmt.Errorf("workflow alerts: write settings: %w", err)
	}
	actor := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(account), Kind: authority.Human}}
	if err := sink.Append(ctx, tx, audit.Event{ID: eventID, At: time.Now().UTC(), Kind: KindSettingsChanged, Actor: actor,
		Target: authority.TargetRef{GUID: tenantID, Class: "tenant"}, Component: "workflow", Outcome: audit.Success,
		Details: details(map[string]string{
			"before.alertsEnabled": strconv.FormatBool(cur.AlertsEnabled), "before.notifyAdmins": strconv.FormatBool(cur.NotifyAdmins),
			"after.alertsEnabled": strconv.FormatBool(next.AlertsEnabled), "after.notifyAdmins": strconv.FormatBool(next.NotifyAdmins)})}); err != nil {
		return fmt.Errorf("workflow alerts: audit: %w", err)
	}
	return nil
}

// LastChange says who last changed the settings and when; at is nil while they were never changed.
func LastChange(ctx context.Context, tx store.Tx, tenantID string) (by string, at *time.Time, err error) {
	err = tx.QueryRow(ctx, `SELECT coalesce(changed_by, ''), changed_at FROM public.workflow_alert_settings WHERE tenant_id = $1::uuid`,
		tenantID).Scan(&by, &at)
	if err != nil && !store.IsNoRows(err) {
		return "", nil, fmt.Errorf("workflow alerts: read last change: %w", err)
	}
	return by, at, nil
}
