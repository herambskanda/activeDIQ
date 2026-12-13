package opalert

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/skenzeriq/activediq/internal/platform/notify/delivery"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// Renderer makes the mail of an alert from its row at send time. Origin is the public origin of the
// console and may be empty: the mail then carries no link.
type Renderer struct{ Origin string }

var _ delivery.Renderer = Renderer{}

// message is what one mail says: the fields ADR-0005 rule 7 names and the subject principal. It holds
// identifiers and codes only, as the row does: never a display name, a DN or an attribute value.
type message struct {
	ID, Reason, Severity, Operation, Subject, DC, Source string
	Item, Step, Attempt                                  int
	Initiators                                           []string
	Findings                                             []finding
	At                                                   time.Time
}

// Render reads the row under the Delivery's tenant (row-level security).
func (r Renderer) Render(ctx context.Context, tx store.Tx, d delivery.Delivery) (delivery.Content, error) {
	m := message{ID: d.Variables["alert"]}
	if !operation.IsGUID(m.ID) {
		return delivery.Content{}, delivery.Refused{Code: "bad_alert_reference"}
	}
	var findings string
	if err := tx.QueryRow(ctx, `SELECT reason, severity, operation_id, item_no, step_no, attempt, initiator_ids,
  COALESCE(subject_principal_id, ''), dc, source, findings::text, created_at
FROM public.security_alerts WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND id = $1::uuid`, m.ID).Scan(
		&m.Reason, &m.Severity, &m.Operation, &m.Item, &m.Step, &m.Attempt, &m.Initiators,
		&m.Subject, &m.DC, &m.Source, &findings, &m.At); err != nil {
		return delivery.Content{}, fmt.Errorf("opalert: reading the alert: %w", err)
	}
	if err := json.Unmarshal([]byte(findings), &m.Findings); err != nil {
		return delivery.Content{}, fmt.Errorf("opalert: stored findings: %w", err)
	}
	return m.content(r.Origin), nil
}

func (m message) content(origin string) delivery.Content {
	var b strings.Builder
	field := func(name, value string) {
		if value == "" {
			value = "none"
		}
		b.WriteString(name + ": " + oneLine(value) + "\n")
	}
	b.WriteString("activeDIQ raised a security alert.\n\n")
	field("Reason", m.Reason)
	field("Severity", m.Severity)
	field("Time", m.At.UTC().Format(time.RFC3339))
	field("Operation", m.Operation)
	if m.Source != "" { // a finding about one step
		field("Step", fmt.Sprintf("item %d, step %d, attempt %d", m.Item, m.Step, m.Attempt))
	}
	field("Subject principal", m.Subject)
	field("Initiator chain", strings.Join(m.Initiators, ", "))
	field("Domain controller", m.DC)
	field("Reported by", m.Source)
	if len(m.Findings) == 0 {
		field("Objects", "")
	} else {
		b.WriteString("Objects:\n")
		for _, f := range m.Findings {
			bases := strings.Join(f.Bases, ", ")
			if bases == "" {
				bases = "unclassified"
			}
			field("  "+oneLine(f.Object), bases)
		}
	}
	field("Alert", m.ID)
	if origin != "" {
		b.WriteString("\nReview it in the activeDIQ console: " + origin + "\n")
	} else {
		b.WriteString("\nReview it in the activeDIQ console.\n")
	}
	return delivery.Content{Subject: oneLine("activeDIQ: " + m.Severity + " security alert (" + m.Reason + ")"), Text: b.String()}
}

// oneLine keeps a stored value on its own line, so it cannot forge another field of the mail.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}
