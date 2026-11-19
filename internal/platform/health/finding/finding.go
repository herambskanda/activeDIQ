// Package finding is the tenant health-finding store: a producer raises a finding under a stable key
// when it sees a condition the tenant owner should know about, clears it when the condition ends, and the
// console lists the open ones (T-2344; first producer: the abandoned-TOTP-notice finding, ENH-09 AC-ENR-10).
//
// Raising is idempotent: at most one open finding exists per (tenant, key), enforced by a partial unique
// index, so a producer that re-evaluates its condition on every run may raise every time. Raise and Clear
// run in the caller's transaction, in the tenant's context, and append one audit event each, in that same
// transaction, only when they change something. A message is fixed producer text: never a secret, a
// personal value or a directory string.
package finding

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.health_findings", Entity: "DM-92", Kind: tablekind.Tenant})

// Audit kinds, registered here by the owner of the events.
const (
	KindRaised  audit.Kind = "health.finding.raised"
	KindCleared audit.Kind = "health.finding.cleared"
)

// MaxMessage bounds a message (the table CHECK holds the same number).
const MaxMessage = 500

// Errors. None carries a submitted value.
var (
	ErrInvalid  = errors.New("health finding: invalid")
	ErrNoTenant = errors.New("health finding: no tenant context")
)

// Severity ranks a finding for the console.
type Severity string

const (
	Info     Severity = "info"
	Warning  Severity = "warning"
	Critical Severity = "critical"
)

var keyRE = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,95}$`)

// Finding is one stored finding. ClearedAt is nil while the finding is open.
type Finding struct {
	ID        string
	Key       string
	Severity  Severity
	Message   string
	RaisedAt  time.Time
	ClearedAt *time.Time
}

// Raise is what a producer submits.
type Raise struct {
	Key      string
	Severity Severity
	Message  string
}

func (r Raise) validate() error {
	switch r.Severity {
	case Info, Warning, Critical:
	default:
		return fmt.Errorf("%w: severity must be info, warning or critical", ErrInvalid)
	}
	if !keyRE.MatchString(r.Key) {
		return fmt.Errorf("%w: key must be lower-case letters, digits, '_' or '.', starting with a letter, at most 96 characters", ErrInvalid)
	}
	if n := len([]rune(r.Message)); n < 1 || n > MaxMessage {
		return fmt.Errorf("%w: message must be 1 to %d characters", ErrInvalid, MaxMessage)
	}
	return nil
}

// Store reads and writes health_findings. Every method runs in the caller's transaction; the tenant is the
// transaction's (app.tenant_id), enforced again by row-level security.
type Store struct {
	audit audit.Sink
	now   func() time.Time
}

// New returns a Store that appends its audit events to sink. now nil means time.Now.
func New(sink audit.Sink, now func() time.Time) *Store {
	if now == nil {
		now = time.Now
	}
	return &Store{audit: sink, now: now}
}

const cols = `id, key, severity, message, raised_at, cleared_at`

type scanner interface{ Scan(dest ...any) error }

func scan(r scanner) (Finding, error) {
	var f Finding
	var sev string
	if err := r.Scan(&f.ID, &f.Key, &sev, &f.Message, &f.RaisedAt, &f.ClearedAt); err != nil {
		return Finding{}, err
	}
	f.Severity = Severity(sev)
	return f, nil
}

func requireTenant(ctx context.Context, tx store.Tx) error {
	var tid string
	if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&tid); err != nil {
		return fmt.Errorf("health finding: tenant context: %w", err)
	}
	if tid == "" {
		return ErrNoTenant
	}
	return nil
}

// Raise opens a finding for the key, or returns the one already open. created reports whether this call
// opened it; only then is an audit event written. An open finding keeps its original severity and message.
func (s *Store) Raise(ctx context.Context, tx store.Tx, by authority.Chain, r Raise) (f Finding, created bool, err error) {
	if err := r.validate(); err != nil {
		return Finding{}, false, err
	}
	if err := requireTenant(ctx, tx); err != nil {
		return Finding{}, false, err
	}
	f, err = scan(tx.QueryRow(ctx, `INSERT INTO public.health_findings (tenant_id, key, severity, message, raised_at)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1, $2, $3, $4)
		ON CONFLICT (tenant_id, key) WHERE cleared_at IS NULL DO NOTHING
		RETURNING `+cols, r.Key, string(r.Severity), r.Message, s.now().UTC()))
	switch {
	case err == nil:
		if err := s.emit(ctx, tx, by, KindRaised, f, f.ID+".raised", f.RaisedAt); err != nil {
			return Finding{}, false, err
		}
		return f, true, nil
	case store.IsNoRows(err):
		f, err = scan(tx.QueryRow(ctx, `SELECT `+cols+` FROM public.health_findings
			WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND key = $1 AND cleared_at IS NULL`, r.Key))
		if err != nil {
			return Finding{}, false, fmt.Errorf("health finding: read open: %w", err)
		}
		return f, false, nil
	default:
		return Finding{}, false, fmt.Errorf("health finding: raise: %w", err)
	}
}

// Clear closes the open finding for the key. cleared is false (and nothing is audited) when none is open.
func (s *Store) Clear(ctx context.Context, tx store.Tx, by authority.Chain, key string) (cleared bool, err error) {
	if !keyRE.MatchString(key) {
		return false, fmt.Errorf("%w: key is not a valid finding key", ErrInvalid)
	}
	if err := requireTenant(ctx, tx); err != nil {
		return false, err
	}
	at := s.now().UTC()
	f, err := scan(tx.QueryRow(ctx, `UPDATE public.health_findings SET cleared_at = greatest($2::timestamptz, raised_at)
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND key = $1 AND cleared_at IS NULL
		RETURNING `+cols, key, at))
	if store.IsNoRows(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("health finding: clear: %w", err)
	}
	if err := s.emit(ctx, tx, by, KindCleared, f, f.ID+".cleared", *f.ClearedAt); err != nil {
		return false, err
	}
	return true, nil
}

// ListOpen returns the tenant's open findings, most severe first, then oldest first. It is what the
// console reads; it never returns another tenant's findings.
func (*Store) ListOpen(ctx context.Context, tx store.Tx) ([]Finding, error) {
	if err := requireTenant(ctx, tx); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT `+cols+` FROM public.health_findings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND cleared_at IS NULL
		ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, raised_at, id`)
	if err != nil {
		return nil, fmt.Errorf("health finding: list: %w", err)
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		f, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("health finding: list: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("health finding: list: %w", err)
	}
	return out, nil
}

func (s *Store) emit(ctx context.Context, tx store.Tx, by authority.Chain, kind audit.Kind, f Finding, id string, at time.Time) error {
	ev := audit.Event{
		ID: "health.finding." + id, Kind: kind, At: at, Actor: by,
		Target:    authority.TargetRef{GUID: f.ID, Class: "health_finding"},
		Component: "health", Outcome: audit.Success,
		// Keys in increasing order, as the envelope requires.
		Details: []audit.Detail{{Key: "key", Value: f.Key}, {Key: "severity", Value: string(f.Severity)}},
	}
	if err := s.audit.Append(ctx, tx, ev); err != nil {
		return fmt.Errorf("health finding: audit %s: %w", kind, err)
	}
	return nil
}
