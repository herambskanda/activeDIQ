package alerts

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// Every read takes a requests.Viewer and applies the party predicate at read time (FR-35): a person who
// has since lost party status, or an admin who lost the grant, sees no alert and counts none. $1 tenant,
// $2 principal, $3 holds workflow.admin.
const mine = ` FROM public.workflow_failure_alerts f
  JOIN public.workflow_requests r ON r.tenant_id = f.tenant_id AND r.id = f.request_id
  WHERE f.tenant_id = $1::uuid AND f.recipient_account_id::text = $2
    AND ($3::boolean OR r.requester_id = $2 OR $2 = ANY(r.current_assignees) OR $2 = ANY(r.former_assignees))`

const cols = `f.request_id::text, f.class, f.failed, f.succeeded, f.skipped, f.blocked, f.cancelled, f.total, f.raised_at, f.acknowledged_at`

// ErrNoAlert is a party who has no alert on the Request. A non-party is answered by the party read first.
var ErrNoAlert = errors.New("workflow alerts: no alert")

// ForRequest returns the viewer's own alert on a Request, or ErrNoAlert. tenantWideRead is the viewer's
// directory read scope; without it the counts are withheld and the second result is true.
func ForRequest(ctx context.Context, tx store.Tx, v requests.Viewer, requestID string, tenantWideRead bool) (Alert, bool, error) {
	if !v.Valid() {
		return Alert{}, false, requests.ErrInvalidViewer
	}
	var a Alert
	var class string
	err := tx.QueryRow(ctx, `SELECT `+cols+mine+` AND f.request_id = $4::uuid ORDER BY f.raised_at DESC LIMIT 1`,
		v.Tenant, v.Principal, v.Admin, requestID).Scan(&a.RequestID, &class, &a.Counts.Failed, &a.Counts.Succeeded,
		&a.Counts.Skipped, &a.Counts.Blocked, &a.Counts.Cancelled, &a.Counts.Total, &a.RaisedAt, &a.AcknowledgedAt)
	if store.IsNoRows(err) {
		return Alert{}, false, ErrNoAlert
	}
	if err != nil {
		return Alert{}, false, fmt.Errorf("workflow alerts: read: %w", err)
	}
	a.Class = Class(class)
	a, withheld := a.disclosed(tenantWideRead)
	return a, withheld, nil
}

// Attention counts the viewer's Requests with an unacknowledged alert (the badge and box).
func Attention(ctx context.Context, tx store.Tx, v requests.Viewer) (int, error) {
	if !v.Valid() {
		return 0, requests.ErrInvalidViewer
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(DISTINCT f.request_id)`+mine+` AND f.acknowledged_at IS NULL`,
		v.Tenant, v.Principal, v.Admin).Scan(&n); err != nil {
		return 0, fmt.Errorf("workflow alerts: count: %w", err)
	}
	return n, nil
}
