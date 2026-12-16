package rbac

import (
	"context"
	"fmt"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// PermissionHolders returns the accounts that hold permission through an active, in-window assignment of a
// role that lists it. It takes no lock: it is for a reader that tells people something, never for a
// decision about access. Scope roots are not judged, so use it only for a control-plane permission.
func (Owners) PermissionHolders(ctx context.Context, tx store.Tx, t tenant.ID, permission string) ([]string, error) {
	if t.IsZero() || permission == "" {
		return nil, fmt.Errorf("rbac: holders: no tenant or permission")
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT a.account_id::text
FROM public.authz_assignments a
JOIN public.authz_role_permissions p ON p.tenant_id = a.tenant_id AND p.role_id = a.role_id
WHERE a.tenant_id = $1::uuid AND p.permission = $2
  AND a.assignment_state = 'active' AND a.valid_from <= clock_timestamp() AND (a.valid_until IS NULL OR a.valid_until > clock_timestamp())
ORDER BY 1`, t.String(), permission)
	if err != nil {
		return nil, fmt.Errorf("rbac: reading permission holders: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("rbac: reading permission holders: %w", err)
		}
		out = append(out, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rbac: reading permission holders: %w", err)
	}
	return out, nil
}
