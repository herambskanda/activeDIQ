package securityalerts

import (
	"fmt"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/authn"
)

func fill(n int, severity, prefix string, from time.Time) []Alert {
	out := make([]Alert, n)
	for i := range out {
		out[i] = Alert{ID: fmt.Sprintf("%s%d", prefix, i), Severity: severity, At: from.Add(time.Duration(i) * time.Minute)}
	}
	return out
}

func TestPageHidesAcknowledgedBeforeTheCap(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	all := fill(101, "high", "a", t0)
	acked := []string{}
	for _, a := range all[1:] { // the oldest, a0, is the one left
		acked = append(acked, a.ID)
	}
	got, more := page(acked, all)
	if len(got) != 1 || got[0].ID != "a0" || more {
		t.Fatalf("got %d, more %v", len(got), more)
	}
}

func TestPageMergesCriticalFirstAndSaysThereIsMore(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)
	used := signIn(authn.AlertBanner{ID: "used", Event: authn.EventBreakGlassUsed, At: t0.Add(-time.Hour), AccountID: "x"})
	got, more := page(nil, fill(100, "high", "a", t0), []Alert{used})
	if len(got) != 100 || !more || got[0].ID != "used" || got[1].ID != "a99" {
		t.Fatalf("len %d more %v first %s %s", len(got), more, got[0].ID, got[1].ID)
	}
	if got, more := page(nil, fill(100, "high", "a", t0)); len(got) != 100 || more {
		t.Fatalf("exactly a page: %d %v", len(got), more)
	}
}
