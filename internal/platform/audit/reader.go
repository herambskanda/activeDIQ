package audit

import (
	"context"
	"errors"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/audit/chain"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// MaxReadBatch caps one ReadAfter call, so a projector cannot pull a whole chain into memory.
const MaxReadBatch = 1000

// ErrBadLimit is returned by ReadAfter for a limit outside 1..MaxReadBatch.
var ErrBadLimit = errors.New("audit: read limit must be between 1 and MaxReadBatch")

// Reader is the read port of the audit chain (ADR-0005 rule 11): the only way a projection reads
// audit_event. Only this package names the table in SQL (fitness rule audit-event-sql), so a reader
// of the chain cannot bypass its decoding or its tenant scoping. Reader is stateless.
type Reader struct{}

// ReadAfter returns up to limit events of tenant tid with seq greater than seq, in seq order, decoded
// from their stored envelopes, and the chain head (the highest seq committed) read in the same
// transaction. Events past the head read first are not returned, so head >= the last returned Seq and
// a caller is caught up when the last Seq (or seq, if none returned) equals head. The caller supplies
// the tenant transaction (store.DB.WithTenant); a transaction for another tenant sees nothing (RLS).
// A tenant that was never initialised has no head: ErrNoHead.
func (Reader) ReadAfter(ctx context.Context, tx store.Tx, tid tenant.ID, seq uint64, limit int) ([]chain.Envelope, uint64, error) {
	if limit < 1 || limit > MaxReadBatch {
		return nil, 0, ErrBadLimit
	}
	var head uint64
	if err := tx.QueryRow(ctx, `SELECT seq FROM audit_head WHERE tenant_id = $1::uuid`, tid.String()).Scan(&head); err != nil {
		if store.IsNoRows(err) {
			return nil, 0, ErrNoHead
		}
		return nil, 0, fmt.Errorf("audit: read head: %w", err)
	}
	rows, err := tx.Query(ctx, `SELECT seq, envelope FROM audit_event WHERE tenant_id = $1::uuid AND seq > $2 AND seq <= $3 ORDER BY seq LIMIT $4`,
		tid.String(), seq, head, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("audit: read events: %w", err)
	}
	defer rows.Close()
	var out []chain.Envelope
	for rows.Next() {
		var s uint64
		var raw []byte
		if err := rows.Scan(&s, &raw); err != nil {
			return nil, 0, fmt.Errorf("audit: read event: %w", err)
		}
		env, err := chain.ParseEnvelope(raw)
		if err != nil {
			return nil, 0, fmt.Errorf("audit: event %d: %w", s, err)
		}
		out = append(out, env)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("audit: read events: %w", err)
	}
	return out, head, nil
}

// Recorded reports whether the chain of tenant tid already holds an event with this ID. An owner
// whose retry would otherwise append a duplicate uses it to detect that a change was already made.
func Recorded(ctx context.Context, tx store.Tx, tid tenant.ID, eventID string) (bool, error) {
	var seen bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.audit_event WHERE tenant_id = $1::uuid AND event_id = $2)`,
		tid.String(), eventID).Scan(&seen); err != nil {
		return false, fmt.Errorf("audit: look up event: %w", err)
	}
	return seen, nil
}
