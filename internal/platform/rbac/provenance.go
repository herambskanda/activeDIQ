package rbac

import (
	"context"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The reads of the sock-puppet check (ADR-0005 rule 8). They only ever find more ties: an assignment
// counts whether it is active, revoked or out of its window, because rows carry no revocation time.

// approvePermission is operation.PermApprove, which rbac does not import.
const approvePermission = "operation.approve"

// ApproveRoles returns the roles that grant, or may once have granted, operation.approve: the built-in
// tenant-owner (it holds every permission without listing this one), a role that lists it now, and
// every role in edited, whose permissions were changed and may have held it.
func ApproveRoles(ctx context.Context, tx store.Tx, t tenant.ID, edited []string) ([]string, error) {
	if edited == nil {
		edited = []string{}
	}
	return provenanceStrings(ctx, tx, `SELECT r.id::text FROM public.authz_roles r
WHERE r.tenant_id = $1::uuid AND ((r.built_in AND r.role_name = $2) OR r.id::text = ANY($3::text[])
  OR EXISTS (SELECT 1 FROM public.authz_role_permissions p WHERE p.tenant_id = r.tenant_id AND p.role_id = r.id AND p.permission = $4))`,
		t.String(), TenantOwnerRole, edited, approvePermission)
}

// GrantedRole reports whether granter assigned one of roles to account itself since `since`.
func GrantedRole(ctx context.Context, tx store.Tx, t tenant.ID, granter, account string, since time.Time, roles []string) (bool, error) {
	return provenanceExists(ctx, tx, `SELECT EXISTS (SELECT 1 FROM public.authz_assignments
WHERE tenant_id = $1::uuid AND subject_kind = 'account' AND account_id = $2::uuid AND granted_by = $3 AND created_at >= $4 AND role_id::text = ANY($5::text[]))`,
		t.String(), account, granter, since, roles)
}

// HoldsRole reports whether account was ever assigned one of roles itself.
func HoldsRole(ctx context.Context, tx store.Tx, t tenant.ID, account string, roles []string) (bool, error) {
	if len(roles) == 0 {
		return false, nil
	}
	return provenanceExists(ctx, tx, `SELECT EXISTS (SELECT 1 FROM public.authz_assignments
WHERE tenant_id = $1::uuid AND subject_kind = 'account' AND account_id = $2::uuid AND role_id::text = ANY($3::text[]))`,
		t.String(), account, roles)
}

// EverTenantOwner reports whether account was ever assigned the built-in tenant-owner role.
func EverTenantOwner(ctx context.Context, tx store.Tx, t tenant.ID, account string) (bool, error) {
	return provenanceExists(ctx, tx, `SELECT EXISTS (SELECT 1 FROM public.authz_assignments a
JOIN public.authz_roles r ON r.tenant_id = a.tenant_id AND r.id = a.role_id
WHERE a.tenant_id = $1::uuid AND a.account_id = $2::uuid AND r.role_name = $3 AND r.built_in)`,
		t.String(), account, TenantOwnerRole)
}

// GroupGrant is a directory group assigned a role.
type GroupGrant struct{ Connection, Group, Role string }

// GroupGrants returns the groups ever assigned one of roles.
func GroupGrants(ctx context.Context, tx store.Tx, t tenant.ID, roles []string) ([]GroupGrant, error) {
	rows, err := tx.Query(ctx, `SELECT group_connection_id::text, group_guid::text, role_id::text FROM public.authz_assignments
WHERE tenant_id = $1::uuid AND subject_kind = 'group' AND role_id::text = ANY($2::text[])`, t.String(), roles)
	if err != nil {
		return nil, fmt.Errorf("rbac: provenance: %w", err)
	}
	defer rows.Close()
	var out []GroupGrant
	for rows.Next() {
		var g GroupGrant
		if err := rows.Scan(&g.Connection, &g.Group, &g.Role); err != nil {
			return nil, fmt.Errorf("rbac: provenance: %w", err)
		}
		out = append(out, g)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rbac: provenance: %w", err)
	}
	return out, nil
}

func provenanceExists(ctx context.Context, tx store.Tx, sql string, args ...any) (bool, error) {
	var ok bool
	if err := tx.QueryRow(ctx, sql, args...).Scan(&ok); err != nil {
		return false, fmt.Errorf("rbac: provenance: %w", err)
	}
	return ok, nil
}

func provenanceStrings(ctx context.Context, tx store.Tx, sql string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("rbac: provenance: %w", err)
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, fmt.Errorf("rbac: provenance: %w", err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rbac: provenance: %w", err)
	}
	return out, nil
}
