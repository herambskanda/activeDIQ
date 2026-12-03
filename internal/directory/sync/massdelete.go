package sync

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/skenzeriq/activediq/internal/directory/inventory"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.sync_mass_delete_refusals", Entity: "DM-19", Kind: tablekind.Tenant})

// Mass-delete acknowledgement (T-1298). A reconcile that inventory.ErrMassDelete refused is recorded; an
// operator with the permission acknowledges the refusal with a note; the next reconcile of the connection
// may delete up to the acknowledged share once. The allowance is spent by the reconcile that deletes or is
// refused again (a lease or listing failure leaves it in force), so a second refusal needs a new note.

// Acknowledgement errors.
var (
	// ErrNoRefusal: the connection has no open refusal to acknowledge (none, or already acknowledged).
	ErrNoRefusal = errors.New("sync: no open mass-delete refusal")
	// ErrInvalidNote: the note is empty or too long.
	ErrInvalidNote = errors.New("sync: the acknowledgement note must be 1 to 1000 characters")
)

// MaxNoteRunes is the longest acknowledgement note.
const MaxNoteRunes = 1000

// AllowanceTTL is how long an acknowledgement stays in force. A lapsed one is not honoured, and the next refusal
// needs a new note: an acknowledgement for a cleanup that never ran must not silently disarm the 20 % net later.
const AllowanceTTL = 24 * time.Hour

// ErrRefusalChanged: the refusal differs from the one the operator reviewed (refreshed, superseded or spent).
var ErrRefusalChanged = errors.New("sync: the refusal changed since it was reviewed; review it again")

// allowanceMargin is added to the share the refused diff needed: the directory may have moved between the refusal and the
// next reconcile, and the operator acknowledged "about this much", not "exactly these objects".
const allowanceMargin = 0.05

// MassDeleteRefusal is one mass-delete refusal episode of one connection.
type MassDeleteRefusal struct {
	ID             string
	Connection     inventory.ConnectionID
	NC             inventory.GUID // empty when the forest-wide share was exceeded
	Gone           int
	Considered     int
	ShareLimit     float64
	State          string // open, acknowledged or consumed
	RefusedAt      time.Time
	Note           string
	AcknowledgedBy string
	AcknowledgedAt time.Time
	AllowShare     float64
	ExpiresAt      time.Time
}

// MassDeleteStore is the only code that touches public.sync_mass_delete_refusals. The zero value is ready;
// every method runs in the caller's tenant transaction.
type MassDeleteStore struct{}

// Open returns the connection's unspent refusal (open or acknowledged), or ErrNoRefusal.
func (MassDeleteStore) Open(ctx context.Context, tx store.Tx, conn inventory.ConnectionID) (MassDeleteRefusal, error) {
	r, err := scanRefusal(tx.QueryRow(ctx, refusalSelect+` WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
AND connection_id = $1::uuid AND state <> 'consumed'`, string(conn)))
	if store.IsNoRows(err) {
		return MassDeleteRefusal{}, ErrNoRefusal
	}
	return r, err
}

// Refused records a refusal: a new open row, or the counts of the connection's open row refreshed. An
// acknowledged row is left alone (its reconcile has not run yet; the refusal that follows it spends it).
func (MassDeleteStore) Refused(ctx context.Context, tx store.Tx, conn inventory.ConnectionID, e *inventory.MassDeleteError, at time.Time) error {
	if e == nil || e.Gone <= 0 || e.Considered < e.Gone {
		return fmt.Errorf("sync: unusable mass-delete refusal")
	}
	limit := e.Share
	if limit <= 0 || limit > 1 {
		limit = inventory.DefaultMassDeleteShare
	}
	needed := e.Needed
	if needed < float64(e.Gone)/float64(e.Considered) {
		needed = float64(e.Gone) / float64(e.Considered)
	}
	// A lapsed acknowledgement is spent so that it neither blocks the unspent-row index nor is honoured later.
	if _, err := tx.Exec(ctx, `UPDATE public.sync_mass_delete_refusals SET state = 'consumed', consumed_at = $2
WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid
AND state = 'acknowledged' AND expires_at <= $2`, string(conn), at.UTC()); err != nil {
		return fmt.Errorf("sync: lapsing a mass-delete acknowledgement: %w", err)
	}
	_, err := tx.Exec(ctx, `INSERT INTO public.sync_mass_delete_refusals (tenant_id, connection_id, nc_guid, gone, considered, share_limit, needed_share, refused_at)
VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::uuid, $2, $3, $4, $5, LEAST(1.0, $7), $6)
ON CONFLICT (tenant_id, connection_id) WHERE state <> 'consumed' DO UPDATE
SET nc_guid = EXCLUDED.nc_guid, gone = EXCLUDED.gone, considered = EXCLUDED.considered, share_limit = EXCLUDED.share_limit, needed_share = EXCLUDED.needed_share, refused_at = EXCLUDED.refused_at
WHERE sync_mass_delete_refusals.state = 'open'`, string(conn), string(e.NC), e.Gone, e.Considered, limit, at.UTC(), needed)
	if err != nil {
		return fmt.Errorf("sync: recording a mass-delete refusal: %w", err)
	}
	return nil
}

// Acknowledge records the operator's note against the connection's open refusal and grants the one-shot
// allowance. by is the human behind the request. The allowance is the refused share plus a margin, at most 1.
// It writes only in the Step's transaction (ADR-0005 rule 10).
func (s MassDeleteStore) Acknowledge(ctx context.Context, st step.Step, conn inventory.ConnectionID, reviewed MassDeleteRefusal, note, by string, at time.Time) (MassDeleteRefusal, error) {
	tx := st.Tx()
	if tx == nil {
		return MassDeleteRefusal{}, fmt.Errorf("sync: an acknowledgement needs the runner's transaction")
	}
	return s.acknowledge(ctx, tx, conn, reviewed, note, by, at)
}

func (MassDeleteStore) acknowledge(ctx context.Context, tx store.Tx, conn inventory.ConnectionID, reviewed MassDeleteRefusal, note, by string, at time.Time) (MassDeleteRefusal, error) {
	note = strings.TrimSpace(note)
	if n := utf8.RuneCountInString(note); n == 0 || n > MaxNoteRunes || !utf8.ValidString(note) || strings.ContainsRune(note, 0) {
		return MassDeleteRefusal{}, ErrInvalidNote
	}
	if by == "" {
		return MassDeleteRefusal{}, fmt.Errorf("sync: an acknowledgement names its principal")
	}
	r, err := scanRefusal(tx.QueryRow(ctx, `UPDATE public.sync_mass_delete_refusals
SET state = 'acknowledged', note = $2, acknowledged_by = $3, acknowledged_at = $4::timestamptz,
    allow_share = LEAST(1.0, needed_share + $5), expires_at = $4::timestamptz + make_interval(secs => $10)
WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND connection_id = $1::uuid AND state = 'open'
AND id = $6::uuid AND gone = $7 AND considered = $8 AND nc_guid = $9
RETURNING `+refusalCols, string(conn), note, by, at.UTC(), allowanceMargin,
		reviewed.ID, reviewed.Gone, reviewed.Considered, string(reviewed.NC), AllowanceTTL.Seconds()))
	if store.IsNoRows(err) {
		// Distinguish "nothing to acknowledge" from "not what was reviewed".
		if _, oerr := (MassDeleteStore{}).Open(ctx, tx, conn); oerr == nil {
			return MassDeleteRefusal{}, ErrRefusalChanged
		}
		return MassDeleteRefusal{}, ErrNoRefusal
	}
	return r, err
}

// Allowance returns the acknowledged share of the connection and the refusal's ID, or ok false (none, or lapsed
// at now). It does not spend it.
func (s MassDeleteStore) Allowance(ctx context.Context, tx store.Tx, conn inventory.ConnectionID, now time.Time) (share float64, id string, ok bool, err error) {
	r, err := s.Open(ctx, tx, conn)
	if errors.Is(err, ErrNoRefusal) || (err == nil && r.State != "acknowledged" || !now.Before(r.ExpiresAt)) {
		return 0, "", false, nil
	}
	if err != nil {
		return 0, "", false, err
	}
	return r.AllowShare, r.ID, true, nil
}

// Spend marks the acknowledged refusal id consumed. It is idempotent: an already spent allowance is fine.
func (MassDeleteStore) Spend(ctx context.Context, tx store.Tx, id string, at time.Time) error {
	_, err := tx.Exec(ctx, `UPDATE public.sync_mass_delete_refusals SET state = 'consumed', consumed_at = $2
WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND id = $1::uuid AND state = 'acknowledged'`, id, at.UTC())
	if err != nil {
		return fmt.Errorf("sync: spending a mass-delete allowance: %w", err)
	}
	return nil
}

const refusalCols = `id::text, connection_id::text, nc_guid, gone, considered, share_limit, state, refused_at,
COALESCE(note, ''), COALESCE(acknowledged_by, ''), COALESCE(acknowledged_at, 'epoch'::timestamptz), COALESCE(allow_share, 0), COALESCE(expires_at, 'epoch'::timestamptz)`
const refusalSelect = `SELECT ` + refusalCols + ` FROM public.sync_mass_delete_refusals`

func scanRefusal(row interface{ Scan(...any) error }) (MassDeleteRefusal, error) {
	var r MassDeleteRefusal
	var conn, nc string
	err := row.Scan(&r.ID, &conn, &nc, &r.Gone, &r.Considered, &r.ShareLimit, &r.State, &r.RefusedAt, &r.Note, &r.AcknowledgedBy, &r.AcknowledgedAt, &r.AllowShare, &r.ExpiresAt)
	r.Connection, r.NC = inventory.ConnectionID(conn), inventory.GUID(nc)
	return r, err
}
