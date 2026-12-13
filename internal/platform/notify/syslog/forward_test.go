package syslog

import (
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
)

func TestForwardedEventSeverityAndFraming(t *testing.T) {
	for severity, want := range map[string]string{"critical": "<106>1 ", "high": "<107>1 ", "": "<110>1 "} {
		e := chain.Envelope{Seq: 7, At: time.Unix(0, 0).UTC(), EventID: "ev-1", Kind: "operation.step.verify_failed", KindVersion: 1,
			Requester: chain.Principal{ID: "u1", Kind: "human"}, Outcome: "failure"}
		e.Details = []chain.Detail{{Key: "objects", Value: "x:C2\r\n<13>1 forged"}}
		if severity != "" {
			e.Details = []chain.Detail{{Key: "alert_severity", Value: severity}, {Key: "objects", Value: "x:C2\r\n<13>1 forged"}}
		}
		b, err := e.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		m, err := message(audit.Record{Kind: audit.RecordEvent, Seq: 7, Event: chain.StoredEvent{Seq: 7, Envelope: b}})
		if err != nil {
			t.Fatal(err)
		}
		s := Format(m)
		if !strings.HasPrefix(s, want) || strings.ContainsAny(s, "\r\n") || !strings.Contains(s, `x:C2\r\n`) {
			t.Fatalf("%q: %q", severity, s)
		}
	}
}

func TestSinkIDNamesItsDestination(t *testing.T) {
	const dest = "0f0e0d0c-0b0a-8908-8706-050403020100"
	id := SinkID(dest)
	// The pattern audit.forward accepts.
	if !regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`).MatchString(id) {
		t.Fatalf("sink id %q", id)
	}
	if got, ok := destinationOf(id); !ok || got != dest {
		t.Fatalf("%q %v", got, ok)
	}
	for _, bad := range []string{"", "syslog_", "syslog_zz0e0d0c0b0a89088706050403020100", "other_0f0e0d0c0b0a89088706050403020100"} {
		if _, ok := destinationOf(bad); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
}
