package alerts

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// KindSettingsChanged audits an effective settings change, before and after.
const KindSettingsChanged audit.Kind = "workflow.alert_settings.changed"

// Settings are the tenant's alert settings (FR-40). The default, and a missing row, is all on.
// EmailEnabled takes effect only while mail is configured.
type Settings struct {
	AlertsEnabled bool
	NotifyAdmins  bool
	EmailEnabled  bool
}

// Reduces says next tells fewer people than s: such a change needs a fresh step-up.
func (s Settings) Reduces(next Settings) bool {
	return (s.AlertsEnabled && !next.AlertsEnabled) || (s.NotifyAdmins && !next.NotifyAdmins) ||
		(s.EmailEnabled && !next.EmailEnabled)
}

// ErrStepUp is a reducing change without a fresh step-up.
var ErrStepUp = errors.New("workflow alerts: step-up required")

// ReadSettings reads the tenant's settings.
func ReadSettings(ctx context.Context, tx store.Tx, tenantID string) (Settings, error) {
	s := Settings{AlertsEnabled: true, NotifyAdmins: true, EmailEnabled: true}
	err := tx.QueryRow(ctx, `SELECT alerts_enabled, notify_admins, email_enabled FROM public.workflow_alert_settings WHERE tenant_id = $1::uuid`,
		tenantID).Scan(&s.AlertsEnabled, &s.NotifyAdmins, &s.EmailEnabled)
	if err != nil && !store.IsNoRows(err) {
		return Settings{}, fmt.Errorf("workflow alerts: read settings: %w", err)
	}
	return s, nil
}

// SetSettings writes next in tx: the row locked FOR UPDATE, an unchanged value writes nothing, a reduction
// without stepUp is ErrStepUp, and the change and its audit event commit together. The caller has checked
// workflow.admin and says whether the session's step-up is fresh. A reduction also queues the mail notice to the
// other tenant-owners and workflow.admin holders, whatever email_enabled says: it cannot be switched off.
func SetSettings(ctx context.Context, tx store.Tx, sink audit.Sink, notice Notice, eventID, tenantID, account string, next Settings, stepUp bool) error {
	if _, err := tx.Exec(ctx, `INSERT INTO public.workflow_alert_settings (tenant_id) VALUES ($1::uuid) ON CONFLICT (tenant_id) DO NOTHING`,
		tenantID); err != nil {
		return fmt.Errorf("workflow alerts: settings row: %w", err)
	}
	var cur Settings
	if err := tx.QueryRow(ctx, `SELECT alerts_enabled, notify_admins, email_enabled FROM public.workflow_alert_settings WHERE tenant_id = $1::uuid FOR UPDATE`,
		tenantID).Scan(&cur.AlertsEnabled, &cur.NotifyAdmins, &cur.EmailEnabled); err != nil {
		return fmt.Errorf("workflow alerts: lock settings: %w", err)
	}
	if cur == next {
		return nil
	}
	if cur.Reduces(next) && !stepUp {
		return ErrStepUp
	}
	if _, err := tx.Exec(ctx, `UPDATE public.workflow_alert_settings SET alerts_enabled = $2, notify_admins = $3, changed_by = $4, email_enabled = $5, changed_at = now(), last_change_reduced = $6
  WHERE tenant_id = $1::uuid`, tenantID, next.AlertsEnabled, next.NotifyAdmins, account, next.EmailEnabled, cur.Reduces(next)); err != nil {
		return fmt.Errorf("workflow alerts: write settings: %w", err)
	}
	actor := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(account), Kind: authority.Human}}
	if err := sink.Append(ctx, tx, audit.Event{ID: eventID, At: time.Now().UTC(), Kind: KindSettingsChanged, Actor: actor,
		Target: authority.TargetRef{GUID: tenantID, Class: "tenant"}, Component: "workflow", Outcome: audit.Success,
		Details: details(map[string]string{
			"before.alertsEnabled": strconv.FormatBool(cur.AlertsEnabled), "before.emailEnabled": strconv.FormatBool(cur.EmailEnabled),
			"before.notifyAdmins": strconv.FormatBool(cur.NotifyAdmins),
			"after.alertsEnabled": strconv.FormatBool(next.AlertsEnabled), "after.emailEnabled": strconv.FormatBool(next.EmailEnabled),
			"after.notifyAdmins": strconv.FormatBool(next.NotifyAdmins)})}); err != nil {
		return fmt.Errorf("workflow alerts: audit: %w", err)
	}
	if !cur.Reduces(next) {
		return nil
	}
	return notice.send(ctx, tx, eventID, tenantID, account, cur, next, actor)
}

// Notice tells the other tenant-owners and workflow.admin holders that alerting was reduced (FR-40).
type Notice struct {
	Mail            Mail
	Holders         Holders
	AdminPermission string
}

func (n Notice) send(ctx context.Context, tx store.Tx, eventID, tenantID, actor string, cur, next Settings, by authority.Chain) error {
	if n.Holders == nil || n.AdminPermission == "" {
		return errors.New("workflow alerts: the notice is not wired")
	}
	t, err := tenantref.TenantFromText(tenantID)
	if err != nil {
		return fmt.Errorf("workflow alerts: notice tenant: %w", err)
	}
	admins, err := n.Holders.PermissionHolders(ctx, tx, t, n.AdminPermission)
	if err != nil {
		return fmt.Errorf("workflow alerts: admins: %w", err)
	}
	owners, err := n.Holders.Holders(ctx, tx, t)
	if err != nil {
		return fmt.Errorf("workflow alerts: owners: %w", err)
	}
	to := slices.Concat(admins, owners)
	slices.Sort(to)
	to = slices.DeleteFunc(slices.Compact(to), func(a string) bool { return a == actor })
	vars := map[string]string{}
	for name, off := range map[string]bool{offAlerts: cur.AlertsEnabled && !next.AlertsEnabled,
		offAdmins: cur.NotifyAdmins && !next.NotifyAdmins, offEmail: cur.EmailEnabled && !next.EmailEnabled} {
		if off {
			vars[name] = "1"
		}
	}
	_, err = n.Mail.enqueue(ctx, tx, delivery.NewDelivery{DedupKey: "wfalertcfg:" + eventID, Purpose: PurposeReduced, Variables: vars,
		Source: delivery.SourceRef{Kind: "workflow_alert_settings", ID: tenantID}}, to, by)
	return err
}

// Change is the last settings change: who, when, and whether it told fewer people (the banner reads Reduced).
type Change struct {
	By      string
	At      time.Time
	Reduced bool
}

// LastChange is the last settings change, or nil while they were never changed.
func LastChange(ctx context.Context, tx store.Tx, tenantID string) (*Change, error) {
	var c Change
	var at *time.Time
	err := tx.QueryRow(ctx, `SELECT coalesce(changed_by, ''), changed_at, last_change_reduced FROM public.workflow_alert_settings WHERE tenant_id = $1::uuid`,
		tenantID).Scan(&c.By, &at, &c.Reduced)
	if err != nil && !store.IsNoRows(err) {
		return nil, fmt.Errorf("workflow alerts: read last change: %w", err)
	}
	if at == nil {
		return nil, nil
	}
	c.At = *at
	return &c, nil
}
