package inventory

import (
	"context"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The reads of the sock-puppet check (ADR-0005 rule 8), inside the caller's tenant transaction. They
// read the DM-17 links authorisation walks, never the derived closure.

// MemberEdge is one group and one direct member of it.
type MemberEdge struct{ Group, Member string }

// LinkParents returns the groups that directly contain any of members, over member and primary-group
// links. More than MaxGroups edges is ErrTooMany, never a truncated answer.
func LinkParents(ctx context.Context, tx store.Tx, t tenant.ID, connection string, members []string) ([]MemberEdge, error) {
	return memberEdges(ctx, tx, `SELECT source_guid::text, target_guid::text FROM public.links
WHERE tenant_id = $1::uuid AND connection_id = $2::uuid AND link_attr IN ('member', 'primary_group') AND state = 'active'
AND target_guid = ANY($3::uuid[]) LIMIT $4`, t.String(), connection, members, MaxGroups+1)
}

// MemberAddsSince returns the adds of any of members that inventory history (DM-18) observed since `since`.
func MemberAddsSince(ctx context.Context, tx store.Tx, t tenant.ID, connection string, members []string, since time.Time) ([]MemberEdge, error) {
	return memberEdges(ctx, tx, `SELECT group_guid::text, member_guid::text FROM public.directory_object_member_changes
WHERE tenant_id = $1::uuid AND connection_id = $2::uuid AND action = 'add' AND member_guid = ANY($3::uuid[]) AND observed_at >= $5 LIMIT $4`,
		t.String(), connection, members, MaxGroups+1, since)
}

// ObjectKnown reports whether the inventory holds the object, so that its memberships are known.
func ObjectKnown(ctx context.Context, tx store.Tx, t tenant.ID, connection, guid string) (bool, error) {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM public.directory_objects
WHERE tenant_id = $1::uuid AND connection_id = $2::uuid AND object_guid = $3::uuid AND state IN ($4, $5))`,
		t.String(), connection, guid, string(ObjLive), string(ObjActive)).Scan(&ok); err != nil {
		return false, fmt.Errorf("inventory: provenance: object row: %w", err)
	}
	return ok, nil
}

func memberEdges(ctx context.Context, tx store.Tx, sql string, args ...any) ([]MemberEdge, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("inventory: provenance: %w", err)
	}
	defer rows.Close()
	var out []MemberEdge
	for rows.Next() {
		var e MemberEdge
		if err := rows.Scan(&e.Group, &e.Member); err != nil {
			return nil, fmt.Errorf("inventory: provenance: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("inventory: provenance: %w", err)
	}
	if len(out) > MaxGroups {
		return nil, ErrTooMany
	}
	return out, nil
}
