package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// inventoryScope serves operation.ScopeReader from inventory's directory_objects, in the caller's tenant
// transaction (ADR-0005 amendment M2b-F4K P1, K-S3). It never reads a directory.
//
// The facts it returns are INVENTORY-observed, not live: they decide only preauth (who may even name an
// object), never a write; rule 7 reads the pinned DC again. AncestorsComplete is the stored
// ancestry_complete flag (maintained by sync, left false on purpose for a broken chain or a container
// moved over the ancestry budget, TM-D32) AND state = 'live', so a row the sync could not resolve decides
// nothing and fails closed. A deleted row also answers LastKnown, from its parent_guid (the sync stores
// lastKnownParent there) and that parent's current row, never from the deleted row's own stored chain.
type inventoryScope struct{}

// InventoryFacts answers one batched query for every object of qs. An object a connection does not hold
// answers Found false; a GUID in two connections is answered per (connection, GUID) of its own query.
func (inventoryScope) InventoryFacts(ctx context.Context, tx store.Tx, t tenant.ID, qs []authority.FactsQuery) ([]operation.InventoryFacts, error) {
	if tx == nil || t.IsZero() {
		return nil, errors.New("server: inventory scope needs a tenant transaction")
	}
	out := make([]operation.InventoryFacts, len(qs))
	if len(qs) == 0 {
		return out, nil
	}
	// Group the GUIDs by connection: one batched statement per connection (an operation names one in
	// practice). The ids are bound as parameters, never formatted into the statement.
	byConn := map[string][]string{}
	for _, q := range qs {
		// A malformed id names no row: it answers Found false (the uniform not-found), not a cast error.
		conn := strings.ToLower(q.Target.Connection)
		if accountUUID.MatchString(conn) && accountUUID.MatchString(strings.ToLower(q.Target.GUID)) {
			byConn[conn] = append(byConn[conn], strings.ToLower(q.Target.GUID))
		}
	}
	type key struct{ conn, guid string }
	rows := map[key]operation.InventoryFacts{}
	for conn, guids := range byConn {
		rs, err := tx.Query(ctx, `SELECT o.object_guid::text, COALESCE(o.nc_guid::text, ''), o.ancestry::text[],
  o.ancestry_complete, o.state, o.observed_at,
  COALESCE(o.parent_guid::text, ''), p.ancestry::text[], COALESCE(p.ancestry_complete AND p.state = 'live', false)
FROM public.directory_objects o
LEFT JOIN public.directory_objects p ON o.state = 'deleted' AND p.tenant_id = o.tenant_id
  AND p.connection_id = o.connection_id AND p.object_guid = o.parent_guid
WHERE o.tenant_id = $1::uuid AND o.connection_id = $2::uuid AND o.object_guid = ANY($3::uuid[])`, t.String(), conn, guids)
		if err != nil {
			return nil, fmt.Errorf("server: reading inventory scope: %w", err)
		}
		for rs.Next() {
			var (
				guid, nc, state, parent  string
				anc, parentAnc           []string
				complete, parentComplete bool
				f                        operation.InventoryFacts
			)
			if err := rs.Scan(&guid, &nc, &anc, &complete, &state, &f.ObservedAt, &parent, &parentAnc, &parentComplete); err != nil {
				rs.Close()
				return nil, fmt.Errorf("server: reading inventory scope: %w", err)
			}
			f.Found, f.NC = true, authority.NamingContextID(nc)
			f.Facts = authority.Facts{Exists: state == "live", Ancestors: anc, AncestorsComplete: complete && state == "live"}
			if state == "deleted" {
				f.Deleted, f.LastKnown = true, lastKnownFacts(guid, nc, parent, parentAnc, parentComplete)
			}
			rows[key{conn, guid}] = f
		}
		err = rs.Err()
		rs.Close()
		if err != nil {
			return nil, fmt.Errorf("server: reading inventory scope: %w", err)
		}
	}
	for i, q := range qs {
		out[i] = rows[key{strings.ToLower(q.Target.Connection), strings.ToLower(q.Target.GUID)}]
	}
	return out, nil
}

// lastKnownFacts judges a deleted object by its last known parent. parentComplete says the parent's row is
// live with a complete chain (false for a missing row). The naming context head needs no row of its own, as
// in the sync's chain derivation. A missing parent, or a chain that holds the object, is incomplete.
func lastKnownFacts(guid, nc, parent string, parentAnc []string, parentComplete bool) authority.Facts {
	switch {
	case parent == "" || parent == guid:
		return authority.Facts{}
	case parent == nc:
		return authority.Facts{Exists: true, Ancestors: []string{parent}, AncestorsComplete: true}
	}
	return authority.Facts{Exists: true, Ancestors: append([]string{parent}, parentAnc...),
		AncestorsComplete: parentComplete && !slices.Contains(parentAnc, guid)}
}

// inventoryRootNCs serves rbac.RootNCs from the same inventory rows as inventoryScope: the naming context an
// OU root lives in, so the backing guard reads it on the pinned DC of that context (25a).
type inventoryRootNCs struct{ db *store.DB }

// NCOf returns the naming context of the root object, or ok false when the inventory does not know it.
func (n inventoryRootNCs) NCOf(ctx context.Context, t tenant.ID, connection, guid string) (authority.NamingContextID, bool, error) {
	var out []operation.InventoryFacts
	err := n.db.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		out, err = inventoryScope{}.InventoryFacts(ctx, tx, t, []authority.FactsQuery{{Target: authority.TargetRef{Connection: connection, GUID: guid}}})
		return err
	})
	if err != nil || len(out) != 1 || !out[0].Found || out[0].NC == "" {
		return "", false, err
	}
	return out[0].NC, true, nil
}
