package alerts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// KindAcknowledged audits an acknowledgement.
const KindAcknowledged audit.Kind = "workflow.alert.acknowledged"

// Acknowledge marks the viewer's own unacknowledged alerts of one Request (FR-42). The account is the
// viewer's, never request input; no other row, Request or Operation changes. An already acknowledged alert
// writes nothing; no alert at all is ErrNoAlert. The caller applies the party guard first.
func Acknowledge(ctx context.Context, tx store.Tx, sink audit.Sink, eventID string, v requests.Viewer, requestID string) error {
	a, _, err := ForRequest(ctx, tx, v, requestID, false)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE public.workflow_failure_alerts SET acknowledged_at = now()
  WHERE tenant_id = $1::uuid AND request_id = $2::uuid AND recipient_account_id::text = $3 AND acknowledged_at IS NULL`,
		v.Tenant, requestID, v.Principal)
	if err != nil {
		return fmt.Errorf("workflow alerts: acknowledge: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if sink == nil {
		return errors.New("workflow alerts: no audit sink")
	}
	actor := authority.Chain{Requester: authority.Principal{ID: authority.PrincipalID(v.Principal), Kind: authority.Human}}
	if err := sink.Append(ctx, tx, audit.Event{ID: eventID, At: time.Now().UTC(), Kind: KindAcknowledged, Actor: actor,
		Target: authority.TargetRef{GUID: requestID, Class: "workflow_request"}, Component: "workflow", Outcome: audit.Success,
		Details: details(map[string]string{"class": string(a.Class)})}); err != nil {
		return fmt.Errorf("workflow alerts: audit: %w", err)
	}
	return nil
}
