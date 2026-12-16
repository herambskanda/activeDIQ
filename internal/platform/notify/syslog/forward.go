package syslog

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	sinkPrefix = "syslog_"
	// facilityAudit is the RFC 5424 "log audit" facility.
	facilityAudit = 13
	// RFC 5424 severities used here.
	sevCritical, sevError, sevInfo = 2, 3, 6
	// deliverBudget bounds one batch; it stays under audit.forward's lease.
	deliverBudget = time.Minute
	resolveBudget = 10 * time.Second
	// maxFrame is the longest RFC 5424 record sent: what RFC 5425 section 4.3.1 asks a receiver to
	// accept (SHOULD). A larger record is sent in parts, never cut.
	maxFrame = 8192
)

// SinkID is the audit.forward sink id of a destination.
func SinkID(destinationID string) string {
	return sinkPrefix + strings.ReplaceAll(destinationID, "-", "")
}

func destinationOf(sink string) (string, bool) {
	h, ok := strings.CutPrefix(sink, sinkPrefix)
	if !ok || len(h) != 32 {
		return "", false
	}
	id := h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
	return id, uuidRe.MatchString(id)
}

// Forwarder makes the sinks of audit.forward from the tenant's syslog destinations (EP-9). No
// destination setting filters or lowers what is sent.
//
// A forwarded event carries identifiers (principal ids, target GUID, operation), and for each change the
// attribute name, the secret mark and the value counts. It carries no attribute value in any form: no
// clear value, no value reference, no commitment and no display snapshot. ADR-0005 rule 11 asks for
// clear values by default; that is not built.
type Forwarder struct {
	db       *store.DB
	dialer   Dialer
	hostname string
}

// NewForwarder returns a Forwarder that reads destinations from db and dials through dialer.
func NewForwarder(db *store.DB, dialer Dialer) (*Forwarder, error) {
	if db == nil || dialer == nil {
		return nil, errors.New("syslog: forwarder needs a database and a dialer")
	}
	host, err := os.Hostname()
	if err != nil {
		host = "" // the header then says "-"
	}
	return &Forwarder{db: db, dialer: dialer, hostname: host}, nil
}

// Resolve is the audit.SinkResolver. It says false only when the destination does not exist, which ends
// the cadence; a failed read gives a sink whose Deliver fails, so the cadence goes on.
func (f *Forwarder) Resolve(t tenant.ID, sink string) (audit.ForwardSink, bool) {
	id, ok := destinationOf(sink)
	if !ok {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), resolveBudget)
	defer cancel()
	var d Destination
	err := f.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		d, err = scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM public.notify_syslog_destinations WHERE tenant_id = $1 AND id = $2::uuid`, t.String(), id))
		return err
	})
	switch {
	case store.IsNoRows(err):
		return nil, false
	case err != nil:
		return &siemSink{err: fmt.Errorf("syslog: read destination: %w", err)}, true
	}
	return &siemSink{f: f, d: d}, true
}

type siemSink struct {
	f   *Forwarder
	d   Destination
	err error
}

var _ audit.ForwardSink = (*siemSink)(nil)

// Deliver implements audit.ForwardSink.
func (s *siemSink) Deliver(ctx context.Context, _ tenant.ID, batch []audit.Record) error {
	if s.err != nil {
		return s.err
	}
	var msgs []Message
	for _, r := range batch {
		ms, err := messages(r, s.f.hostname)
		if err != nil {
			return fmt.Errorf("syslog: render record %d: %w", r.Seq, err)
		}
		msgs = append(msgs, ms...)
	}
	ctx, cancel := context.WithTimeout(ctx, deliverBudget)
	defer cancel()
	return Send(ctx, s.f.dialer, s.d, msgs...)
}

type wirePrincipal struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

type wireChange struct {
	Attribute   string `json:"attribute"`
	Secret      bool   `json:"secret,omitzero"`
	BeforeCount uint64 `json:"before_count"`
	AfterCount  uint64 `json:"after_count"`
}

// wireEvent is the JSON text of a forwarded event. JSON escapes every control character, so no value
// can start a second record.
type wireEvent struct {
	Type        string            `json:"type"`
	Tenant      string            `json:"tenant"`
	Seq         uint64            `json:"seq"`
	Hash        string            `json:"hash"`
	PrevHash    string            `json:"prev_hash"`
	EventID     string            `json:"event_id"`
	Kind        string            `json:"kind"`
	At          time.Time         `json:"at"`
	Requester   wirePrincipal     `json:"requester"`
	Via         []wirePrincipal   `json:"via,omitempty"`
	Component   string            `json:"component,omitempty"`
	Connection  string            `json:"connection,omitempty"`
	TargetGUID  string            `json:"target_guid,omitempty"`
	TargetClass string            `json:"target_class,omitempty"`
	Parent      string            `json:"parent,omitempty"`
	Operation   string            `json:"operation,omitempty"`
	Item        *uint64           `json:"item,omitempty"`
	Step        *uint64           `json:"step,omitempty"`
	Outcome     string            `json:"outcome"`
	Reason      string            `json:"reason,omitempty"`
	PlanHash    string            `json:"plan_hash,omitempty"`
	Changes     []wireChange      `json:"changes,omitempty"`
	Details     map[string]string `json:"details,omitempty"`
}

type wireCheckpoint struct {
	Type       string           `json:"type"`
	Checkpoint chain.Checkpoint `json:"checkpoint"`
}

// wirePart is one piece of a record too long for one frame. Joining Data of parts 1 to Parts of the
// same record type and seq gives the record's JSON text.
type wirePart struct {
	Type          string `json:"type"`
	Seq           uint64 `json:"seq"`
	EventID       string `json:"event_id,omitempty"`
	Kind          string `json:"kind,omitempty"`
	AlertReason   string `json:"alert_reason,omitempty"`
	AlertSeverity string `json:"alert_severity,omitempty"`
	Part          int    `json:"part"`
	Parts         int    `json:"parts"`
	Data          string `json:"data"`
}

// marshalText renders v as JSON under the strict options (ADR-0004 rule 7). No string reaching it can be
// invalid UTF-8: event strings come from chain.ParseEnvelope, which refuses it, a checkpoint's key id is
// refused by canon when it is signed, and split cuts parts on rune boundaries.
func marshalText(v any) (string, error) {
	b, err := json.Marshal(v, json.Deterministic(true))
	return string(b), err
}

// messages renders one record as one message, or as parts when it would exceed maxFrame. The severity
// comes from the event's alert_severity detail, and every part carries it.
func messages(r audit.Record, hostname string) ([]Message, error) {
	m := Message{Facility: facilityAudit, Severity: sevInfo, Hostname: hostname, App: "activediq", ID: "audit." + string(r.Kind)}
	head := wirePart{Type: string(r.Kind) + "_part", Seq: r.Seq}
	var body any
	switch r.Kind {
	case audit.RecordCheckpoint:
		body = wireCheckpoint{Type: string(r.Kind), Checkpoint: r.Checkpoint}
	case audit.RecordEvent:
		e, err := chain.ParseEnvelope(r.Event.Envelope)
		if err != nil {
			return nil, err
		}
		w := wireEvent{Type: string(r.Kind), Tenant: canonUUID(e.Tenant), Seq: r.Event.Seq,
			Hash: hex.EncodeToString(r.Event.Hash[:]), PrevHash: hex.EncodeToString(r.Event.PrevHash[:]),
			EventID: e.EventID, Kind: e.Kind, At: e.At.UTC(), Requester: wirePrincipal(e.Requester),
			Component: e.Component, Connection: e.Connection, TargetGUID: e.TargetGUID, TargetClass: e.TargetClass,
			Parent: e.Parent, Operation: e.Operation, Outcome: e.Outcome, Reason: e.Reason, PlanHash: e.PlanHash}
		if e.HasStep {
			w.Item, w.Step = &e.Item, &e.Step
		}
		for _, p := range e.Via {
			w.Via = append(w.Via, wirePrincipal(p))
		}
		for _, c := range e.Changes {
			w.Changes = append(w.Changes, wireChange{Attribute: c.Attribute, Secret: c.Secret, BeforeCount: c.BeforeCount, AfterCount: c.AfterCount})
		}
		for _, d := range e.Details {
			if w.Details == nil {
				w.Details = map[string]string{}
			}
			w.Details[d.Key] = d.Value
		}
		switch w.Details["alert_severity"] {
		case "critical":
			m.Severity = sevCritical
		case "high":
			m.Severity = sevError
		}
		head.EventID, head.Kind = w.EventID, w.Kind
		head.AlertReason, head.AlertSeverity = w.Details["alert_reason"], w.Details["alert_severity"]
		m.Time, body = w.At, w
	default:
		return nil, fmt.Errorf("unknown record kind %q", r.Kind)
	}
	if m.Time.IsZero() {
		m.Time = time.Now() // one time for every part
	}
	text, err := marshalText(body)
	if err != nil {
		return nil, err
	}
	room := maxFrame - len(Format(m)) // Format of the empty message is the header
	if len(text) <= room {
		m.Text = text
		return []Message{m}, nil
	}
	// The envelope of a part, measured with the widest part numbers.
	head.Part, head.Parts = len(text), len(text)
	empty, err := marshalText(head)
	if err != nil {
		return nil, err
	}
	chunks, err := split(text, room-len(empty))
	if err != nil {
		return nil, err
	}
	out := make([]Message, len(chunks))
	for i, c := range chunks {
		head.Part, head.Parts, head.Data = i+1, len(chunks), c
		if m.Text, err = marshalText(head); err != nil {
			return nil, err
		}
		out[i] = m
	}
	return out, nil
}

// split cuts JSON text into pieces that each take at most room bytes as a JSON string (where only a
// quote or a backslash of it grows, to two). It cuts after a ';' or ',' when one is in the second half
// of a piece, so an object GUID of a list stays whole.
func split(text string, room int) ([]string, error) {
	var out []string
	for len(text) > 0 {
		end, used, sep := 0, 0, 0
		for i, c := range text {
			n := utf8.RuneLen(c)
			if c == '"' || c == '\\' {
				n = 2
			}
			if used+n > room {
				break
			}
			used += n
			end = i + utf8.RuneLen(c)
			if c == ';' || c == ',' {
				sep = end
			}
		}
		if end == 0 {
			return nil, errors.New("no room for the record in a frame")
		}
		if end < len(text) && sep > end/2 {
			end = sep
		}
		out = append(out, text[:end])
		text = text[end:]
	}
	return out, nil
}

func canonUUID(u [16]byte) string {
	h := hex.EncodeToString(u[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
