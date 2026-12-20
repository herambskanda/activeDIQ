package authn

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// DisplayNames returns the display name of each of the tenant's accounts named in ids, in the caller's
// transaction. An id that is not an account of the tenant is absent from the answer.
func DisplayNames(ctx context.Context, tx store.Tx, t tenant.ID, ids []string) (map[string]string, error) {
	out := make(map[string]string, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := tx.Query(ctx, `SELECT id::text, display_name FROM public.authn_accounts
WHERE tenant_id = $1::uuid AND id::text = ANY($2::text[])`, t.String(), ids)
	if err != nil {
		return nil, fmt.Errorf("authn: reading display names: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err := rows.Scan(&id, &name); err != nil {
			return nil, fmt.Errorf("authn: reading display names: %w", err)
		}
		out[id] = name
	}
	return out, rows.Err()
}
