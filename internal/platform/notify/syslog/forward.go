package syslog

import (
	"context"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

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
// destination setting filters or lowers what is sent. A forwarded event carries references and
// commitments for personal values, never the clear values.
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
	msgs := make([]Message, len(batch))
	for i, r := range batch {
		m, err := message(r)
		if err != nil {
			return fmt.Errorf("syslog: render record %d: %w", r.Seq, err)
		}
		m.Hostname = s.f.hostname
		msgs[i] = m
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

// message renders one record. The severity comes from the event's alert_severity detail.
func message(r audit.Record) (Message, error) {
	m := Message{Facility: facilityAudit, Severity: sevInfo, App: "activediq", ID: "audit." + string(r.Kind)}
	var body any
	switch r.Kind {
	case audit.RecordCheckpoint:
		body = wireCheckpoint{Type: string(r.Kind), Checkpoint: r.Checkpoint}
	case audit.RecordEvent:
		e, err := chain.ParseEnvelope(r.Event.Envelope)
		if err != nil {
			return Message{}, err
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
		m.Time, body = w.At, w
	default:
		return Message{}, fmt.Errorf("unknown record kind %q", r.Kind)
	}
	b, err := json.Marshal(body, json.Deterministic(true), jsontext.AllowInvalidUTF8(true))
	if err != nil {
		return Message{}, err
	}
	m.Text = string(b)
	return m, nil
}

func canonUUID(u [16]byte) string {
	h := hex.EncodeToString(u[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}
