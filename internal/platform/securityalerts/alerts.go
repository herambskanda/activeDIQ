// Package securityalerts is what a tenant owner sees and acknowledges of the security alerts: the rows
// of public.security_alerts (written by operation/opalert) and the AN-8 owner alerts that could not be
// mailed, in one list. An acknowledgement is the store Action security.alert.acknowledge, audited, and
// hides an alert only from the owner who gave it; nothing is deleted (M2b plan section 7).
package securityalerts

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authn"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/rbac"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.security_alert_acks", Entity: "DM-97", Kind: tablekind.Tenant, AppendOnly: true})

// The kinds of an alert.
const (
	KindOperation = "operation"
	KindSignIn    = "sign_in"
)

// Permit says whether the reader may acknowledge an alert.
type Permit string

// The permits.
const (
	Allowed Permit = "allowed"
	// NeedsStepUp is the sole owner acknowledging a critical alert about themselves.
	NeedsStepUp Permit = "step_up"
	Refused     Permit = "refused"
)

const pageSize = 100

// ErrNotFound is an alert the tenant does not have.
var ErrNotFound = errors.New("securityalerts: no such alert")

// Finding is one object an alert names, with the reason codes.
type Finding struct {
	Object string   `json:"object"`
	Bases  []string `json:"bases"`
}

// Alert is one row of the list. It holds identifiers and codes only.
type Alert struct {
	ID, Kind, Severity, Reason string
	At                         time.Time
	Operation                  string
	Item, Step, Attempt        int
	Initiators                 []string
	Subject, DC, Source        string
	Findings                   []Finding
}

// permit is the acknowledge rule. A critical alert is closed to the principals it is about (the
// initiator chain and the subject) while another owner exists; the sole owner may, with step-up.
func permit(a Alert, principal string, owners []string) Permit {
	switch {
	case !slices.Contains(owners, principal):
		return Refused
	case a.Severity != operation.SeverityCritical,
		a.Subject != principal && !slices.Contains(a.Initiators, principal):
		return Allowed
	case len(owners) == 1:
		return NeedsStepUp
	}
	return Refused
}

// signIn is an AN-8 banner as an alert. A used break-glass account is critical and is both the initiator
// and the subject of its alert.
func signIn(b authn.AlertBanner) Alert {
	a := Alert{ID: b.ID, Kind: KindSignIn, Severity: operation.SeverityHigh, Reason: b.Event, At: b.At}
	if b.Event == authn.EventBreakGlassUsed {
		a.Severity = operation.SeverityCritical
		if b.AccountID != "" {
			a.Initiators, a.Subject = []string{b.AccountID}, b.AccountID
		}
	}
	return a
}

// order puts critical first, then the newest.
func order(a, b Alert) int {
	ac, bc := a.Severity == operation.SeverityCritical, b.Severity == operation.SeverityCritical
	switch {
	case ac && !bc:
		return -1
	case bc && !ac:
		return 1
	}
	return b.At.Compare(a.At)
}

const columns = `SELECT a.id::text, a.severity, a.reason, a.created_at, a.operation_id, a.item_no, a.step_no, a.attempt,
  a.initiator_ids, coalesce(a.subject_principal_id, ''), a.dc, a.source, a.findings::text
FROM public.security_alerts a`

func scan(rows store.Rows) ([]Alert, error) {
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		a := Alert{Kind: KindOperation}
		var findings string
		if err := rows.Scan(&a.ID, &a.Severity, &a.Reason, &a.At, &a.Operation, &a.Item, &a.Step, &a.Attempt,
			&a.Initiators, &a.Subject, &a.DC, &a.Source, &findings); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(findings), &a.Findings); err != nil {
			return nil, fmt.Errorf("securityalerts: findings: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// listed is one alert with what the reader may do with it.
type listed struct {
	Alert
	Permit Permit
}

// page merges the sources into what one reader is shown: without the alerts they acknowledged, critical
// first and then newest, at most pageSize; more says that others wait behind them. The sources' queries
// leave the acknowledged out before their own limit too, so old ones never crowd out a newer alert.
func page(acked []string, sources ...[]Alert) (out []Alert, more bool) {
	hidden := make(map[string]bool, len(acked))
	for _, id := range acked {
		hidden[id] = true
	}
	for _, src := range sources {
		for _, a := range src {
			if !hidden[a.ID] {
				out = append(out, a)
			}
		}
	}
	slices.SortStableFunc(out, order)
	if len(out) > pageSize {
		return out[:pageSize], true
	}
	return out, false
}

// list is what principal has not acknowledged. It reads the owners without the owner lock: a poll
// decides nothing, and the Action checks again under the lock.
func list(ctx context.Context, tx store.Tx, t tenant.ID, principal string) (out []listed, more bool, err error) {
	owners, err := rbac.Owners{}.Holders(ctx, tx, t)
	if err != nil {
		return nil, false, err
	}
	if !slices.Contains(owners, principal) {
		return nil, false, operation.ErrDenied
	}
	rows, err := tx.Query(ctx, columns+`
WHERE a.tenant_id = $1::uuid AND NOT EXISTS (SELECT 1 FROM public.security_alert_acks k
  WHERE k.tenant_id = a.tenant_id AND k.alert_id = a.id AND k.principal_id = $2)
ORDER BY (a.severity = 'critical') DESC, a.created_at DESC, a.id LIMIT $3`, t.String(), principal, pageSize+1)
	if err != nil {
		return nil, false, fmt.Errorf("securityalerts: listing: %w", err)
	}
	alerts, err := scan(rows)
	if err != nil {
		return nil, false, fmt.Errorf("securityalerts: listing: %w", err)
	}
	hidden, err := acked(ctx, tx, t, principal)
	if err != nil {
		return nil, false, err
	}
	banners, err := (&authn.AlertDrain{}).AlertBanners(ctx, tx, t, hidden, "")
	if err != nil {
		return nil, false, fmt.Errorf("securityalerts: listing sign-in alerts: %w", err)
	}
	signIns := make([]Alert, len(banners))
	for i, b := range banners {
		signIns[i] = signIn(b)
	}
	merged, more := page(hidden, alerts, signIns)
	for _, a := range merged {
		out = append(out, listed{Alert: a, Permit: permit(a, principal, owners)})
	}
	return out, more, nil
}

func acked(ctx context.Context, tx store.Tx, t tenant.ID, principal string) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT alert_id::text FROM public.security_alert_acks WHERE tenant_id = $1::uuid AND principal_id = $2`, t.String(), principal)
	if err != nil {
		return nil, fmt.Errorf("securityalerts: acknowledgements: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("securityalerts: acknowledgements: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// find reads one alert of either kind, acknowledged or not.
func find(ctx context.Context, tx store.Tx, t tenant.ID, id string) (Alert, error) {
	rows, err := tx.Query(ctx, columns+` WHERE a.tenant_id = $1::uuid AND a.id = $2::uuid`, t.String(), id)
	if err != nil {
		return Alert{}, fmt.Errorf("securityalerts: reading: %w", err)
	}
	alerts, err := scan(rows)
	if err != nil {
		return Alert{}, fmt.Errorf("securityalerts: reading: %w", err)
	}
	if len(alerts) == 1 {
		return alerts[0], nil
	}
	banners, err := (&authn.AlertDrain{}).AlertBanners(ctx, tx, t, nil, id)
	if err != nil {
		return Alert{}, fmt.Errorf("securityalerts: reading sign-in alerts: %w", err)
	}
	if len(banners) == 1 {
		return signIn(banners[0]), nil
	}
	return Alert{}, ErrNotFound
}
