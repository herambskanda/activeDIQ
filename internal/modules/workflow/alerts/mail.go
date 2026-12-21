package alerts

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/platform/authn/tenantref"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/authz"
	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/notify/settings"
	"github.com/skenzeriq/activediq/internal/platform/searchkey"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The mail purposes (FR-36, FR-40).
const (
	PurposeFailed  = "workflow.request.failed"
	PurposeReduced = "workflow.alert_settings.reduced"
	PurposeDigest  = "workflow.request.failed.digest"
)

// The codes of a mail that must no longer be sent.
const (
	codeNoAlert     = "alert_not_visible"
	subjectFailed   = "activeDIQ: an approved change did not complete"
	subjectReduced  = "activeDIQ: failed-change alerting was reduced"
	templateVersion = 1
)

// The names of the variables of a reduction notice; each is present only when that setting was turned off.
const (
	offAlerts = "alertsOff"
	offAdmins = "adminsOff"
	offEmail  = "emailOff"
)

// Enqueuer queues mail; *delivery.Deliveries is one.
type Enqueuer interface {
	EnqueueEach(ctx context.Context, tx store.Tx, nd delivery.NewDelivery, accounts []string, by authority.Chain) error
	EnqueueEachNotSent(ctx context.Context, tx store.Tx, nd delivery.NewDelivery, accounts []string, by authority.Chain, code string) error
}

// Mail queues the alert mails in the caller's transaction. A Delivery holds ids only; MailRenderer
// writes the message at send time. While no relay is configured the Delivery is recorded as not sent
// (mail_not_configured), so configuring one later sends no old notice (FR-36).
type Mail struct {
	Deliveries Enqueuer
	// Configured says the tenant has a mail relay; nil reads the notify settings.
	Configured func(ctx context.Context, tx store.Tx) (bool, error)
}

func (m Mail) enqueue(ctx context.Context, tx store.Tx, nd delivery.NewDelivery, accounts []string, by authority.Chain) (queued bool, err error) {
	if m.Deliveries == nil {
		return false, errors.New("workflow alerts: mail is not wired")
	}
	configured := m.Configured
	if configured == nil {
		configured = relayConfigured
	}
	ok, err := configured(ctx, tx)
	if err != nil {
		return false, fmt.Errorf("workflow alerts: mail settings: %w", err)
	}
	if len(accounts) == 0 {
		return false, nil
	}
	nd.TemplateVersion = templateVersion
	if !ok {
		// A key of its own: a digest of the same hour must still go out once mail is configured.
		nd.DedupKey += ":off"
		if err := m.Deliveries.EnqueueEachNotSent(ctx, tx, nd, accounts, by, delivery.CodeMailNotConfigured); err != nil {
			return false, fmt.Errorf("workflow alerts: record mail not sent: %w", err)
		}
		return false, nil
	}
	if err := m.Deliveries.EnqueueEach(ctx, tx, nd, accounts, by); err != nil {
		return false, fmt.Errorf("workflow alerts: queue mail: %w", err)
	}
	return true, nil
}

func relayConfigured(ctx context.Context, tx store.Tx) (bool, error) {
	s, err := (settings.Store{}).Get(ctx, tx)
	return s.Relay != nil, err
}

// MailRenderer renders the three purposes. The subjects are constants and the bodies hold only enums, numbers,
// the Request id and the configured origin, so no user-controlled text reaches a header or a body (FR-37).
type MailRenderer struct {
	// Origin is the canonical https origin (no trailing slash); empty sends no link.
	Origin          string
	Holders         Holders
	AdminPermission string
	// Scopes gives the recipient's directory read scope; nil withholds the counts.
	Scopes interface {
		For(ctx context.Context, tx store.Tx, t tenant.ID, chain authority.Chain, perm authz.Permission) (authz.ReadScope, error)
	}
}

var _ delivery.Renderer = MailRenderer{}

var errRender = errors.New("workflow alerts: cannot render the delivery")

// Render implements delivery.Renderer. It judges the recipient of alert mail again at every attempt.
func (r MailRenderer) Render(ctx context.Context, tx store.Tx, d delivery.Delivery) (delivery.Content, error) {
	if r.Holders == nil || r.AdminPermission == "" || d.Recipient.Account == "" {
		return delivery.Content{}, errRender
	}
	// The tenant is the transaction's, never the Delivery's.
	var raw string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(current_setting('app.tenant_id', true), '')`).Scan(&raw); err != nil {
		return delivery.Content{}, err
	}
	tid, err := tenantref.TenantFromText(raw)
	if err != nil {
		return delivery.Content{}, errRender
	}
	// The reduction notice is not judged again: its recipients were fixed by the transaction that reduced
	// alerting, so whoever did that cannot withhold it by revoking their roles before dispatch. It names
	// only which settings were turned off.
	if d.Purpose == PurposeReduced {
		return r.reduced(d.Variables), nil
	}
	admins, err := r.Holders.PermissionHolders(ctx, tx, tid, r.AdminPermission)
	if err != nil {
		return delivery.Content{}, err
	}
	admin := slices.Contains(admins, d.Recipient.Account)
	switch d.Purpose {
	case PurposeFailed:
		wide, err := r.tenantWide(ctx, tx, tid, d.Recipient.Account)
		if err != nil {
			return delivery.Content{}, err
		}
		v := requests.Viewer{Tenant: tid.String(), Principal: d.Recipient.Account, Admin: admin}
		a, withheld, err := ForRequest(ctx, tx, v, d.Variables["request"], wide)
		if errors.Is(err, ErrNoAlert) {
			return delivery.Content{}, delivery.Refused{Code: codeNoAlert}
		}
		if err != nil {
			return delivery.Content{}, err
		}
		return r.failed(a, withheld), nil
	case PurposeDigest:
		// The digest names no Request; it goes only to someone who can still see an open alert.
		n, err := Attention(ctx, tx, requests.Viewer{Tenant: tid.String(), Principal: d.Recipient.Account, Admin: admin})
		if err != nil {
			return delivery.Content{}, err
		}
		if n == 0 {
			return delivery.Content{}, delivery.Refused{Code: codeNoAlert}
		}
		return r.digest(), nil
	}
	return delivery.Content{}, errRender
}

func (r MailRenderer) tenantWide(ctx context.Context, tx store.Tx, t tenant.ID, account string) (bool, error) {
	if r.Scopes == nil {
		return false, nil
	}
	chain := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(account), Kind: authority.Human}}
	scope, err := r.Scopes.For(ctx, tx, t, chain, searchkey.DirectoryRead)
	if errors.Is(err, authz.ErrOwnerDead) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("workflow alerts: read scope: %w", err)
	}
	return scope.TenantWide(), nil
}

var classText = map[Class]string{
	ItemFailed:   "Some items of an approved change failed.",
	RunFailed:    "An approved change failed.",
	NotExecuted:  "An approved change was not executed.",
	RunCancelled: "An approved change was cancelled after items failed.",
}

func (r MailRenderer) failed(a Alert, withheld bool) delivery.Content {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nRequest: %s\n", classText[a.Class], a.RequestID)
	if !withheld {
		c := a.Counts
		fmt.Fprintf(&b, "Items: %d failed, %d succeeded, %d skipped, %d blocked, %d cancelled, %d total.\n",
			c.Failed, c.Succeeded, c.Skipped, c.Blocked, c.Cancelled, c.Total)
	}
	if r.Origin != "" {
		fmt.Fprintf(&b, "Open (sign in required): %s/requests/%s\n", r.Origin, a.RequestID)
	}
	return delivery.Content{Subject: subjectFailed, Text: b.String()}
}

func (r MailRenderer) digest() delivery.Content {
	text := "More approved changes did not complete. They are not mailed one by one this hour.\n"
	if r.Origin != "" {
		text += "Open (sign in required): " + r.Origin + "/requests\n"
	}
	return delivery.Content{Subject: subjectFailed, Text: text}
}

func (r MailRenderer) reduced(vars map[string]string) delivery.Content {
	var b strings.Builder
	b.WriteString("Failed-change alerting now tells fewer people.\n")
	for _, s := range []struct{ name, text string }{
		{offAlerts, "Failed-change alerts were turned off."},
		{offAdmins, "Alerts to workflow administrators were turned off."},
		{offEmail, "Alert e-mail was turned off."},
	} {
		if vars[s.name] != "" {
			b.WriteString(s.text + "\n")
		}
	}
	if r.Origin != "" {
		fmt.Fprintf(&b, "Open (sign in required): %s\n", r.Origin)
	}
	return delivery.Content{Subject: subjectReduced, Text: b.String()}
}
