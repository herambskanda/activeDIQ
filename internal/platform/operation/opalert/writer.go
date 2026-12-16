// Package opalert keeps the security alerts of the operation kernel (ADR-0005 rules 7 and 8,
// ADR-0009 §6): public.security_alerts, written in the transaction that decides what an alert is about.
// It inserts only; delivery and acknowledgement are separate. It stores identifiers and reason codes,
// never names or values.
package opalert

import (
	"context"
	"encoding/json/v2"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.security_alerts", Entity: "DM-96", Kind: tablekind.Tenant})

// Writer is the operation.Alerter.
type Writer struct{}

var _ operation.Alerter = Writer{}

// Bounds of what one row holds. They match the CHECKs of the table, so nothing a directory or a
// connector sends can make the insert fail.
const (
	maxKey       = 300
	maxCode      = 64 // reason, operation, source
	maxPrincipal = 200
	maxDC        = 255
	maxInitiator = 16
)

type finding struct {
	Object string   `json:"object"`
	Bases  []string `json:"bases"`
}

// Alert inserts a. A Key already recorded for the tenant changes nothing and is not an error, so a
// duplicate never rolls back an outcome or a cancel.
func (Writer) Alert(ctx context.Context, tx store.Tx, t tenant.ID, a operation.Alert) error {
	findings, err := json.Marshal(cleanFindings(a.Objects))
	if err != nil {
		return fmt.Errorf("opalert: encoding findings: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO public.security_alerts
  (tenant_id, dedupe_key, reason, severity, operation_id, item_no, step_no, attempt, initiator_ids, subject_principal_id, dc, source, findings)
VALUES ($1::uuid, $2, $3, $4, $5, $6, $7, $8, $9, NULLIF($10, ''), $11, $12, $13::jsonb)
ON CONFLICT (tenant_id, dedupe_key) DO NOTHING`,
		t.String(), operation.BoundText(a.Key, maxKey), operation.BoundText(a.Reason, maxCode), a.Severity, operation.BoundText(a.Operation, maxCode),
		max(a.Step.Item, 0), max(a.Step.Step, 0), max(a.Attempt, 0), initiators(a), operation.BoundText(string(a.Principal), maxPrincipal),
		operation.BoundText(a.DC, maxDC), operation.BoundText(a.Source, maxCode), string(findings)); err != nil {
		return fmt.Errorf("opalert: inserting the alert: %w", err)
	}
	return nil
}

// initiators are the principal ids behind the change: the requester, then the delegation chain.
func initiators(a operation.Alert) []string {
	ids := []string{}
	if a.Initiator.Requester.ID != "" {
		ids = append(ids, operation.BoundText(string(a.Initiator.Requester.ID), maxPrincipal))
	}
	for _, v := range a.Initiator.Via {
		if len(ids) == maxInitiator {
			break
		}
		ids = append(ids, operation.BoundText(string(v.ID), maxPrincipal))
	}
	return ids
}

// cleanFindings is the row's form of operation.CleanFindings.
func cleanFindings(fs []step.Tier0Finding) []finding {
	clean := operation.CleanFindings(fs)
	out := make([]finding, len(clean))
	for i, f := range clean {
		out[i] = finding{Object: f.Object, Bases: append([]string{}, f.Bases...)}
	}
	return out
}
