// Package opalert keeps the security alerts of the operation kernel (ADR-0005 rules 7 and 8,
// ADR-0009 §6): public.security_alerts, written in the transaction that decides what an alert is about.
// It inserts only; delivery and acknowledgement are separate. It stores identifiers and reason codes,
// never names or values.
package opalert

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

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
	maxBasis     = 16
	maxFindings  = 200
	maxInitiator = 16
)

// invalidObject stands for a finding whose object id is not a GUID: the finding is kept, the text is not.
const invalidObject = "invalid"

var (
	guidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	basisRe = regexp.MustCompile(`^(C[0-9]{1,2}|E[0-9]{1,2}|designated)$`)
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
		t.String(), bound(a.Key, maxKey), bound(a.Reason, maxCode), a.Severity, bound(a.Operation, maxCode),
		max(a.Step.Item, 0), max(a.Step.Step, 0), max(a.Attempt, 0), initiators(a), bound(string(a.Principal), maxPrincipal),
		bound(a.DC, maxDC), bound(a.Source, maxCode), string(findings)); err != nil {
		return fmt.Errorf("opalert: inserting the alert: %w", err)
	}
	return nil
}

// initiators are the principal ids behind the change: the requester, then the delegation chain.
func initiators(a operation.Alert) []string {
	ids := []string{}
	if a.Initiator.Requester.ID != "" {
		ids = append(ids, bound(string(a.Initiator.Requester.ID), maxPrincipal))
	}
	for _, v := range a.Initiator.Via {
		if len(ids) == maxInitiator {
			break
		}
		ids = append(ids, bound(string(v.ID), maxPrincipal))
	}
	return ids
}

func cleanFindings(fs []step.Tier0Finding) []finding {
	out := make([]finding, 0, min(len(fs), maxFindings))
	for _, f := range fs[:min(len(fs), maxFindings)] {
		c := finding{Object: invalidObject, Bases: []string{}}
		if guidRe.MatchString(f.Object) {
			c.Object = f.Object
		}
		for _, b := range f.Bases[:min(len(f.Bases), maxBasis)] {
			if !basisRe.MatchString(b) {
				b = "unclassified"
			}
			c.Bases = append(c.Bases, b)
		}
		out = append(out, c)
	}
	return out
}

// bound makes s storable: valid UTF-8, no NUL, at most n bytes cut on a rune boundary.
func bound(s string, n int) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, ""), "\x00", "")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
