package syslog

import (
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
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
		ms, err := messages(audit.Record{Kind: audit.RecordEvent, Seq: 7, Event: chain.StoredEvent{Seq: 7, Envelope: b}}, "h")
		if err != nil || len(ms) != 1 {
			t.Fatal(len(ms), err)
		}
		s := Format(ms[0])
		if !strings.HasPrefix(s, want) || strings.ContainsAny(s, "\r\n") || !strings.Contains(s, `x:C2\r\n`) {
			t.Fatalf("%q: %q", severity, s)
		}
	}
}

// A record over the frame limit goes in parts: none is over it, together they are the whole record, and
// no object of a 200-finding Tier-0 event is cut in two.
func TestLargeEventIsSentInParts(t *testing.T) {
	var objects []string
	for i := range 200 {
		objects = append(objects, fmt.Sprintf("22222222-2222-4222-8222-%012d:C1,C2,C3,C4,C5", i))
	}
	e := chain.Envelope{Seq: 9, At: time.Unix(0, 0).UTC(), EventID: "ev-9", Kind: "operation.step.verify_failed", KindVersion: 1,
		Requester: chain.Principal{ID: "u1", Kind: "human"}, Outcome: "failure",
		Details: []chain.Detail{{Key: "alert_reason", Value: "tier0_after_write"}, {Key: "alert_severity", Value: "critical"},
			{Key: "objects", Value: strings.Join(objects, ";")}}}
	b, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ms, err := messages(audit.Record{Kind: audit.RecordEvent, Seq: 9, Event: chain.StoredEvent{Seq: 9, Envelope: b}}, strings.Repeat("h", 255))
	if err != nil || len(ms) < 2 {
		t.Fatal(len(ms), err)
	}
	var whole strings.Builder
	var parts []string
	for i, m := range ms {
		if f := Format(m); len(f) > maxFrame || !strings.HasPrefix(f, "<106>1 ") {
			t.Fatalf("part %d: %d bytes %.20q", i+1, len(f), f)
		}
		var p wirePart
		if err := json.Unmarshal([]byte(m.Text), &p); err != nil {
			t.Fatal(err)
		}
		if p.Type != "event_part" || p.Seq != 9 || p.EventID != "ev-9" || p.AlertReason != "tier0_after_write" || p.Part != i+1 || p.Parts != len(ms) {
			t.Fatalf("part %d: %+v", i+1, p)
		}
		whole.WriteString(p.Data)
		parts = append(parts, p.Data)
	}
	var got wireEvent
	if err := json.Unmarshal([]byte(whole.String()), &got); err != nil || got.Details["objects"] != strings.Join(objects, ";") {
		t.Fatalf("joined record differs: %v", err)
	}
	for _, o := range objects {
		if !slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(p, o[:36]) }) {
			t.Fatalf("%s is cut in two", o[:36])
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
