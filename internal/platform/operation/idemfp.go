package operation

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The purge of operations.idempotency_fp (ADR-0005 amendment M2b-F4K, M7 and M8): a fingerprint is kept
// for 24 hours. The sweeper nulls older ones in batches, and a keyed submit nulls one batch as a fallback
// for a tenant whose sweep is dead. The age gate of the compare stays the security control.
const (
	idemFpBatch         = 200
	idemFpSweepBatches  = 5
	idemFpSubmitTimeout = 5 * time.Second
)

// purgeIdemFp nulls the fingerprints older than 24 hours, up to batches batches, each in its own short
// transaction. A locked row is left for a later run, so it never waits on a submit.
func purgeIdemFp(ctx context.Context, t tenant.ID, tx txFunc, batches int) error {
	for range batches {
		var n int64
		if err := tx(ctx, func(ctx context.Context, q store.Tx) error {
			tag, err := q.Exec(ctx, `WITH stale AS MATERIALIZED (
SELECT tenant_id, id FROM public.operations WHERE tenant_id = $1::uuid AND idempotency_fp IS NOT NULL
  AND created_at < now() - interval '24 hours' ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED)
UPDATE public.operations o SET idempotency_fp = NULL FROM stale
WHERE o.tenant_id = $1::uuid AND o.tenant_id = stale.tenant_id AND o.id = stale.id`, t.String(), idemFpBatch)
			if err != nil {
				return fmt.Errorf("operation: purging idempotency fingerprints: %w", err)
			}
			n = tag.RowsAffected()
			return nil
		}); err != nil {
			return err
		}
		if n < idemFpBatch {
			return nil
		}
	}
	return nil
}

// purgeIdemFpOnSubmit is the fallback after a keyed submit committed. It never fails the submit.
func (r *Runner) purgeIdemFpOnSubmit(ctx context.Context, t tenant.ID) {
	ctx, cancel := context.WithTimeout(ctx, idemFpSubmitTimeout)
	defer cancel()
	if err := purgeIdemFp(ctx, t, r.txFor(t), 1); err != nil {
		slog.WarnContext(ctx, "operation: idempotency fingerprint purge failed", "tenant_id", t.String(), "sqlstate", store.SQLState(err))
	}
}
