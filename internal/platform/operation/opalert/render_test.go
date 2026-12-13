package opalert

import (
	"strings"
	"testing"
	"time"
)

func TestMailCarriesEveryField(t *testing.T) {
	m := message{ID: "a1", Reason: "tier0_after_write", Severity: "critical", Operation: "op1", Subject: "p9", DC: "dc1",
		Source: "connector", Item: 2, Step: 3, Attempt: 4, Initiators: []string{"p1", "p2\nSeverity: low"},
		Findings: []finding{{Object: "g1", Bases: []string{"C2", "E1"}}, {Object: "g2"}},
		At:       time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
	got := m.content("https://diq.example")
	for _, line := range []string{"Reason: tier0_after_write", "Severity: critical", "Time: 2026-12-13T10:00:00Z", "Operation: op1",
		"Step: item 2, step 3, attempt 4", "Subject principal: p9", "Initiator chain: p1, p2 Severity: low", "Domain controller: dc1",
		"Reported by: connector", "  g1: C2, E1", "  g2: unclassified", "Alert: a1",
		"Review it in the activeDIQ console: https://diq.example"} {
		if !strings.Contains("\n"+got.Text, "\n"+line+"\n") {
			t.Errorf("no line %q in\n%s", line, got.Text)
		}
	}
	if got.Subject != "activeDIQ: critical security alert (tier0_after_write)" {
		t.Errorf("subject = %q", got.Subject)
	}
	if bare := m.content("").Text; strings.Contains(bare, "://") {
		t.Errorf("a link without a public URL:\n%s", bare)
	}
}
