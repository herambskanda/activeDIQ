package provision

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// MaxListTenants bounds one page of ListTenants.
const MaxListTenants = 500

// ListTenants returns up to limit tenant IDs that sort after the given one, in ID order (keyset paging: pass
// the zero ID for the first page and the last ID returned for the next). It is the platform walk a
// singleton tick makes so that it can then work each tenant in that tenant's own transaction.
func ListTenants(ctx context.Context, db *store.DB, after tenant.ID, limit int) ([]tenant.ID, error) {
	if limit < 1 || limit > MaxListTenants {
		return nil, fmt.Errorf("provision: list limit %d is outside 1..%d", limit, MaxListTenants)
	}
	var out []tenant.ID
	err := db.WithPlatform(ctx, "tenant walk: list tenants for a singleton tick", func(ctx context.Context, tx store.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id::text FROM public.tenants WHERE $1::uuid IS NULL OR id > $1::uuid ORDER BY id LIMIT $2`,
			nullable(after), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			id, err := tenant.Parse(s)
			if err != nil {
				return err
			}
			out = append(out, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("provision: list tenants: %w", err)
	}
	return out, nil
}

func nullable(id tenant.ID) any {
	if id.IsZero() {
		return nil
	}
	return id.String()
}
