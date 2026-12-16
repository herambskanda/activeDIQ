package alerts

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var (
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_failure_alerts", Entity: "DM-65", Kind: tablekind.Tenant})
	_ = tablekind.Declare(tablekind.Table{Name: "public.workflow_alert_settings", Entity: "DM-65", Kind: tablekind.Tenant})
)

// Audit kinds (FR-43).
const (
	KindRaised      audit.Kind = "workflow.alert.raised"
	KindNoRecipient audit.Kind = "workflow.alert.no_recipient"
	KindCapped      audit.Kind = "workflow.alert.recipients_capped"
	KindSuppressed  audit.Kind = "workflow.alert.suppressed"
	KindDigested    audit.Kind = "workflow.alert.digested"
)

// Closer is what the Request completion consumer calls, in the transaction that ends the Request.
type Closer interface {
	OnClosed(ctx context.Context, tx store.Tx, t tenant.ID, c Closed) error
}

// Holders reads who holds workflow.admin and who owns the tenant.
type Holders interface {
	PermissionHolders(ctx context.Context, tx store.Tx, t tenant.ID, permission string) ([]string, error)
	Holders(ctx context.Context, tx store.Tx, t tenant.ID) ([]string, error)
}

// Raiser is the Closer.
type Raiser struct {
	Holders         Holders
	Audit           audit.Sink
	AdminPermission string
	Mail            Mail
	NewID           func() string    // audit event ids
	Now             func() time.Time // nil: time.Now
}

var _ Closer = Raiser{}

var by = authority.Chain{Requester: authority.Principal{ID: "workflow-failed-change-alert", Kind: authority.System}}

// OnClosed raises the alerts of one ended Request in tx: the settings row FOR SHARE (a concurrent
// switch-off waits), one recipient resolution, one batched insert, then the mail (when email_enabled) and the audit events. A replay
// inserts nothing and writes no raised event. The number of statements does not depend on the item count.
func (r Raiser) OnClosed(ctx context.Context, tx store.Tx, t tenant.ID, c Closed) error {
	class, raise := Classify(c)
	if !raise {
		return nil
	}
	if r.Holders == nil || r.Audit == nil || r.NewID == nil || r.AdminPermission == "" {
		return errors.New("workflow alerts: the raiser is not wired")
	}
	s := Settings{AlertsEnabled: true, NotifyAdmins: true, EmailEnabled: true}
	err := tx.QueryRow(ctx, `SELECT alerts_enabled, notify_admins, email_enabled FROM public.workflow_alert_settings
  WHERE tenant_id = $1::uuid FOR SHARE`, t.String()).Scan(&s.AlertsEnabled, &s.NotifyAdmins, &s.EmailEnabled)
	if err != nil && !store.IsNoRows(err) {
		return fmt.Errorf("workflow alerts: read settings: %w", err)
	}
	// The stored requester and definition, never caller input. A requester that is no account (an ITSM
	// connection) has no accounts row and is skipped.
	var p Parties
	var definition, planHash string
	var version int
	if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT a.id::text FROM public.authn_accounts a WHERE a.tenant_id = r.tenant_id AND a.id::text = r.requester_id), ''),
  ARRAY(SELECT DISTINCT d.decider FROM public.workflow_approval_decisions d
    JOIN public.authn_accounts a ON a.tenant_id = d.tenant_id AND a.id::text = d.decider
    WHERE d.tenant_id = r.tenant_id AND d.request_id = r.id AND d.plan_revision = r.plan_revision AND d.decision IN ('approve', 'pass') ORDER BY d.decider),
  r.definition_id, r.definition_version, coalesce(r.plan_hash, '')
  FROM public.workflow_requests r WHERE r.tenant_id = $1::uuid AND r.id = $2::uuid`, t.String(), c.RequestID).Scan(
		&p.Requester, &p.Deciders, &definition, &version, &planHash); err != nil {
		return fmt.Errorf("workflow alerts: read request: %w", err)
	}
	info := map[string]string{"class": string(class), "definitionId": definition,
		"definitionVersion": strconv.Itoa(version), "planHash": planHash}
	countDetails(info, c.Items)
	if !s.AlertsEnabled {
		info["setting"] = "alerts_enabled"
		return r.audit(ctx, tx, KindSuppressed, c.RequestID, info)
	}
	if p.Admins, err = r.Holders.PermissionHolders(ctx, tx, t, r.AdminPermission); err != nil {
		return fmt.Errorf("workflow alerts: admins: %w", err)
	}
	if p.Owners, err = r.Holders.Holders(ctx, tx, t); err != nil {
		return fmt.Errorf("workflow alerts: owners: %w", err)
	}
	to, dropped, unowned := Recipients(p, s.NotifyAdmins)
	tag, err := tx.Exec(ctx, `INSERT INTO public.workflow_failure_alerts
  (tenant_id, request_id, recipient_account_id, class, failed, succeeded, skipped, blocked, cancelled, total)
  SELECT $1::uuid, $2::uuid, x::uuid, $3, $4, $5, $6, $7, $8, $9 FROM unnest($10::text[]) x
  ON CONFLICT (tenant_id, request_id, recipient_account_id, class) DO NOTHING`,
		t.String(), c.RequestID, string(class), c.Items.Failed, c.Items.Succeeded, c.Items.Skipped, c.Items.Blocked, c.Items.Cancelled, c.Items.Total, to)
	if err != nil {
		return fmt.Errorf("workflow alerts: insert: %w", err)
	}
	if len(to) > 0 && tag.RowsAffected() == 0 {
		return nil // already raised
	}
	if s.EmailEnabled {
		if err := r.mail(ctx, tx, t, c.RequestID, class, to); err != nil {
			return err
		}
	}
	if unowned {
		if err := r.audit(ctx, tx, KindNoRecipient, c.RequestID, info); err != nil {
			return err
		}
	}
	if dropped > 0 {
		if err := r.audit(ctx, tx, KindCapped, c.RequestID, map[string]string{"class": string(class), "dropped": strconv.Itoa(dropped)}); err != nil {
			return err
		}
	}
	info["recipients"] = strconv.Itoa(len(to))
	return r.audit(ctx, tx, KindRaised, c.RequestID, info)
}

// The most failed-change alert mails one recipient gets in an hour; the rest fold into one digest (FR-39).
const maxAlertMailsPerHour = 10

// mail queues the mail of one raised alert. A recipient over the hourly budget gets no mail of their own
// but, once per clock hour, one digest. The budget counts the recipient's alert rows, so it is separate
// from every other mail purpose, and the in-app row is written whatever it says. The completion consumer's
// cursor lock serialises the raises of a tenant, so concurrent closes cannot overrun it.
func (r Raiser) mail(ctx context.Context, tx store.Tx, t tenant.ID, request string, class Class, to []string) error {
	var over []string
	if err := tx.QueryRow(ctx, `SELECT ARRAY(SELECT f.recipient_account_id::text FROM public.workflow_failure_alerts f
  WHERE f.tenant_id = $1::uuid AND f.recipient_account_id::text = ANY($2::text[]) AND f.raised_at > now() - interval '1 hour'
  GROUP BY f.recipient_account_id HAVING count(*) > $3::int ORDER BY 1)`, t.String(), to, maxAlertMailsPerHour).Scan(&over); err != nil {
		return fmt.Errorf("workflow alerts: mail budget: %w", err)
	}
	each := slices.DeleteFunc(slices.Clone(to), func(a string) bool { return slices.Contains(over, a) })
	if _, err := r.Mail.enqueue(ctx, tx, delivery.NewDelivery{DedupKey: "wfalert:" + request + ":" + string(class),
		Purpose: PurposeFailed, Variables: map[string]string{"request": request},
		Source: delivery.SourceRef{Kind: "workflow_request", ID: request}}, each, by); err != nil {
		return err
	}
	if len(over) == 0 {
		return nil
	}
	// Every field of the digest is the same for the whole hour, so the next overflow finds this Delivery.
	hour := r.now().UTC().Format("2006010215")
	queued, err := r.Mail.enqueue(ctx, tx, delivery.NewDelivery{DedupKey: "wfalertdig:" + hour, Purpose: PurposeDigest,
		Variables: map[string]string{"hour": hour}, Source: delivery.SourceRef{Kind: "workflow_alert_digest", ID: hour}}, over, by)
	if err != nil || !queued {
		return err
	}
	return r.audit(ctx, tx, KindDigested, request, map[string]string{"class": string(class), "digested": strconv.Itoa(len(over))})
}

func (r Raiser) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r Raiser) audit(ctx context.Context, tx store.Tx, kind audit.Kind, request string, info map[string]string) error {
	if err := r.Audit.Append(ctx, tx, audit.Event{ID: r.NewID(), At: r.now().UTC(), Kind: kind, Actor: by,
		Target: authority.TargetRef{GUID: request, Class: "workflow_request"}, Component: "workflow", Outcome: audit.Success,
		Details: details(info)}); err != nil {
		return fmt.Errorf("workflow alerts: audit %s: %w", kind, err)
	}
	return nil
}
