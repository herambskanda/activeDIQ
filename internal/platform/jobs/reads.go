package jobs

// What another package's sweeper may ask of the queue. public.jobs is registered global, so only this
// package names it in SQL (ADR-0002 T5); the tenant is always an explicit predicate.

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

const (
	hasLiveJob = `SELECT EXISTS (SELECT 1 FROM public.jobs WHERE tenant_id = $1::uuid AND kind = $2
AND state IN ('available', 'running') AND args->>$3 = $4)`
	hasDiscardedJob = `SELECT EXISTS (SELECT 1 FROM public.jobs WHERE tenant_id = $1::uuid AND kind = $2
AND unique_key = $3 AND state = 'discarded')`
)

// HasLive reports whether tenant t has an available or running job of kind whose args hold value at argKey.
func HasLive(ctx context.Context, tx store.Tx, t tenant.ID, kind, argKey, value string) (bool, error) {
	var found bool
	if err := tx.QueryRow(ctx, hasLiveJob, t.String(), kind, argKey, value).Scan(&found); err != nil {
		return false, fmt.Errorf("jobs: read live jobs: %w", err)
	}
	return found, nil
}

// HasDiscarded reports whether tenant t has a discarded job of kind under uniqueKey. A unique key
// de-duplicates live jobs only, so a sweeper asks this before it queues the same work again.
func HasDiscarded(ctx context.Context, tx store.Tx, t tenant.ID, kind, uniqueKey string) (bool, error) {
	var found bool
	if err := tx.QueryRow(ctx, hasDiscardedJob, t.String(), kind, uniqueKey).Scan(&found); err != nil {
		return false, fmt.Errorf("jobs: read discarded jobs: %w", err)
	}
	return found, nil
}
