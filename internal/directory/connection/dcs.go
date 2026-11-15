package connection

import (
	"context"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Bounds and default of the persisted sync interval; the migration's CHECK states the same numbers.
const (
	DefaultSyncInterval = time.Hour
	MinSyncInterval     = 5 * time.Minute
	MaxSyncInterval     = 24 * time.Hour
)

// maxDCs bounds one observation: a forest has tens of DCs, and an unbounded write is a defect.
const maxDCs = 5000

// DCObservation is one DC as a sync cycle saw it. DSAGUID is the canonical lower-case text of the objectGUID
// of the DC's NTDS Settings object.
type DCObservation struct {
	DSAGUID   string
	Reachable bool
}

// DomainController is a stored DC row. LastSeen is nil if no cycle ever reached it.
type DomainController struct {
	DSAGUID    string
	Reachable  bool
	LastSeen   *time.Time
	ObservedAt time.Time
}

// RecordDomainControllers replaces the connection's DC set with what a cycle saw at `at`: each observed DC is
// upserted (last_seen advances only while the DC is reachable) and a DC no longer described is removed, so the
// total is the forest's, not history. One statement set in the caller's tenant transaction.
func (Store) RecordDomainControllers(ctx context.Context, tx store.Tx, id ID, obs []DCObservation, at time.Time) error {
	if err := requireTenant(ctx, tx); err != nil {
		return err
	}
	if _, err := ParseID(string(id)); err != nil {
		return err
	}
	if len(obs) > maxDCs {
		return fmt.Errorf("%w: too many domain controllers", ErrInvalid)
	}
	guids := make([]string, 0, len(obs))
	for _, o := range obs {
		if !uuidText.MatchString(o.DSAGUID) {
			return fmt.Errorf("%w: domain controller GUID", ErrInvalid)
		}
		guids = append(guids, o.DSAGUID)
		var seen *time.Time
		if o.Reachable {
			seen = &at
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.domain_controllers (tenant_id, connection_id, dsa_guid, reachable, last_seen, observed_at)
			SELECT c.tenant_id, c.id, $2::uuid, $3, $4, $5 FROM public.connections c WHERE c.id = $1::uuid
			ON CONFLICT (tenant_id, connection_id, dsa_guid) DO UPDATE SET reachable = EXCLUDED.reachable,
			  last_seen = COALESCE(EXCLUDED.last_seen, public.domain_controllers.last_seen), observed_at = EXCLUDED.observed_at`,
			string(id), o.DSAGUID, o.Reachable, seen, at.UTC()); err != nil {
			return fmt.Errorf("connection: record domain controller: %w", err)
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM public.domain_controllers WHERE connection_id = $1::uuid AND NOT (dsa_guid = ANY($2::uuid[]))`,
		string(id), guids); err != nil {
		return fmt.Errorf("connection: prune domain controllers: %w", err)
	}
	return nil
}

// DomainControllers lists the connection's stored DCs, ordered by GUID.
func (Store) DomainControllers(ctx context.Context, tx store.Tx, id ID) ([]DomainController, error) {
	if err := requireTenant(ctx, tx); err != nil {
		return nil, err
	}
	if _, err := ParseID(string(id)); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `SELECT dsa_guid::text, reachable, last_seen, observed_at FROM public.domain_controllers
		WHERE connection_id = $1::uuid ORDER BY dsa_guid LIMIT $2`, string(id), maxDCs)
	if err != nil {
		return nil, fmt.Errorf("connection: list domain controllers: %w", err)
	}
	defer rows.Close()
	var out []DomainController
	for rows.Next() {
		var d DomainController
		if err := rows.Scan(&d.DSAGUID, &d.Reachable, &d.LastSeen, &d.ObservedAt); err != nil {
			return nil, fmt.Errorf("connection: scan domain controller: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RecordDomainControllers records what a sync cycle saw of the connection's DCs, in a tenant transaction.
func (r *Registry) RecordDomainControllers(ctx context.Context, tid tenant.ID, id ID, obs []DCObservation, at time.Time) error {
	return r.with(ctx, tid, func(ctx context.Context, tx store.Tx) error { return r.s.RecordDomainControllers(ctx, tx, id, obs, at) })
}

// DomainControllers lists the connection's stored DCs.
func (r *Registry) DomainControllers(ctx context.Context, tid tenant.ID, id ID) (ds []DomainController, err error) {
	err = r.with(ctx, tid, func(ctx context.Context, tx store.Tx) (e error) { ds, e = r.s.DomainControllers(ctx, tx, id); return })
	return ds, err
}

// SyncInterval returns the connection's persisted sync interval (DefaultSyncInterval unless changed).
func (r *Registry) SyncInterval(ctx context.Context, tid tenant.ID, id ID) (time.Duration, error) {
	c, err := r.Get(ctx, tid, id)
	if err != nil {
		return 0, err
	}
	return c.SyncInterval, nil
}
