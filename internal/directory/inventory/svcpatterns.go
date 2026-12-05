package inventory

import (
	"context"
	"fmt"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.inventory_service_account_patterns", Entity: "DM-16", Kind: tablekind.Directory})

// MaxServiceAccountPatterns bounds the list a tenant keeps, so the bound array stays small.
const MaxServiceAccountPatterns = 200

// ServiceAccountPatterns is the tenant's logon-name pattern list of the probable-service-account
// signal (spec 6.7). It runs in the caller's tenant transaction; RLS is the tenant boundary.
type ServiceAccountPatterns struct{}

// Add stores pattern (literal text, 1-256 characters, no NUL). A repeat is a no-op.
func (ServiceAccountPatterns) Add(ctx context.Context, tx store.Tx, pattern string) error {
	if strings.TrimSpace(pattern) == "" || len(pattern) > 256 {
		return ErrInvalid
	}
	if _, err := (store.LikePattern{}).Contains(pattern); err != nil {
		return ErrInvalid
	}
	if err := requireTenant(ctx, tx); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM public.inventory_service_account_patterns`).Scan(&n); err != nil {
		return fmt.Errorf("inventory: count service-account patterns: %w", err)
	}
	if n >= MaxServiceAccountPatterns {
		return ErrInvalid
	}
	_, err := tx.Exec(ctx, `INSERT INTO public.inventory_service_account_patterns (tenant_id, pattern)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1::text) ON CONFLICT (tenant_id, pattern) DO NOTHING`, pattern)
	if err != nil {
		return writeErr("add service-account pattern", err)
	}
	return nil
}

// Remove deletes pattern from the list; a pattern not on it is a no-op.
func (ServiceAccountPatterns) Remove(ctx context.Context, tx store.Tx, pattern string) error {
	if err := requireTenant(ctx, tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.inventory_service_account_patterns WHERE pattern = $1::text`, pattern); err != nil {
		return writeErr("remove service-account pattern", err)
	}
	return nil
}

// Load returns the tenant's patterns as escaped LIKE patterns (contains, literal), ready for
// reportsql.Inputs. An empty list is empty: only the SPN and flag legs apply.
func (ServiceAccountPatterns) Load(ctx context.Context, tx store.Tx) ([]store.LikePattern, error) {
	rows, err := tx.Query(ctx, `SELECT pattern FROM public.inventory_service_account_patterns ORDER BY pattern LIMIT $1::int`, MaxServiceAccountPatterns)
	if err != nil {
		return nil, fmt.Errorf("inventory: load service-account patterns: %w", err)
	}
	defer rows.Close()
	var out []store.LikePattern
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return nil, fmt.Errorf("inventory: load service-account patterns: %w", err)
		}
		lp, err := (store.LikePattern{}).Contains(p)
		if err != nil {
			continue // a stored row the builder refuses can never match; the CHECK keeps this unreachable
		}
		out = append(out, lp)
	}
	return out, rows.Err()
}
