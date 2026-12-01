package inventory

import (
	"context"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ContactFacts is what the collected inventory knows of an object's contact attributes: the help desk's
// fallback for the 24-hour destination rule (ENH-09 4.13) while the connector delivers no per-attribute
// replication metadata. It never carries a value except the synced text of the attributes asked for.
type ContactFacts struct {
	// Observed is false when the inventory holds no live observation of the object.
	Observed bool
	// ObservedAt is the as-of of the observation the values come from.
	ObservedAt time.Time
	// Synced holds the observed text of each asked attribute that had a single string value.
	Synced map[string]string
	// ChangedSince names the asked attributes that a change record observed after the cut-off lists, or
	// every asked attribute when the object itself was created after the cut-off.
	ChangedSince map[string]bool
}

// ContactFacts reads ContactFacts for one object and the attributes named (lower-case JSON keys of the
// object's attribute bag, such as "mail" and "mobile"). since is the cut-off for ChangedSince.
func (r *Reader) ContactFacts(ctx context.Context, tid tenant.ID, conn ConnectionID, obj GUID, attrs []string, since time.Time) (ContactFacts, error) {
	if len(attrs) == 0 || len(attrs) > 8 {
		return ContactFacts{}, ErrInvalid
	}
	out := ContactFacts{Synced: map[string]string{}, ChangedSince: map[string]bool{}}
	err := r.with(ctx, tid, func(ctx context.Context, tx store.Tx) error {
		var state string
		var bag map[string]any
		err := tx.QueryRow(ctx, `SELECT observed_at, state, attributes FROM public.directory_objects
			WHERE tenant_id = $1::uuid AND connection_id = $2::uuid AND object_guid = $3::uuid`,
			tid.String(), string(conn), string(obj)).Scan(&out.ObservedAt, &state, &bag)
		if store.IsNoRows(err) {
			return nil
		}
		if err != nil {
			return err
		}
		out.Observed = state == "live" || state == "active"
		for _, a := range attrs {
			if s, ok := bag[a].(string); ok {
				out.Synced[a] = s
			}
		}
		rows, err := tx.Query(ctx, `SELECT change_kind, attributes_changed FROM public.directory_object_changes
			WHERE tenant_id = $1::uuid AND connection_id = $2::uuid AND object_guid = $3::uuid AND observed_at > $4
			AND change_kind IN ('created', 'edited')`, tid.String(), string(conn), string(obj), since)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kind string
			var changed []string
			if err := rows.Scan(&kind, &changed); err != nil {
				return err
			}
			for _, a := range attrs {
				if kind == "created" {
					out.ChangedSince[a] = true
				}
				for _, c := range changed {
					if c == a {
						out.ChangedSince[a] = true
					}
				}
			}
		}
		return rows.Err()
	})
	if err != nil {
		return ContactFacts{}, fmt.Errorf("inventory: contact facts: %w", err)
	}
	return out, nil
}
