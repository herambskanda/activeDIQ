package sync

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tablekind"
)

var _ = tablekind.Declare(tablekind.Table{Name: "public.sync_settings", Entity: "DM-19", Kind: tablekind.Tenant})

// The cadence of the incremental cycle (T-1199). The bounds are also a CHECK in migration 0115.
const (
	DefaultCadence = 5 * time.Minute
	MinCadence     = time.Minute
	MaxCadence     = time.Hour
)

// ErrCadenceBounds: the interval is outside MinCadence..MaxCadence. The stored value is unchanged. The
// message names the bounds and never the submitted value's source.
var ErrCadenceBounds = fmt.Errorf("sync: the incremental cadence must be between %s and %s", MinCadence, MaxCadence)

// ErrCadenceStale: the setting changed since the caller read it.
var ErrCadenceStale = errors.New("sync: the cadence changed since it was read")

// ValidCadence reports whether d is a cadence the tenant may set.
func ValidCadence(d time.Duration) error {
	if d < MinCadence || d > MaxCadence || d%time.Second != 0 {
		return ErrCadenceBounds
	}
	return nil
}

// Settings is the tenant's sync setting. Version 0 is the install default (no row).
type Settings struct {
	IncrementalInterval time.Duration
	Version             int
}

// SettingsStore reads and writes sync_settings in the caller's tenant transaction.
type SettingsStore struct{}

// Get returns the tenant's cadence, or the default (Version 0) when none was set.
func (SettingsStore) Get(ctx context.Context, tx store.Tx) (Settings, error) {
	if err := requireTenant(ctx, tx); err != nil {
		return Settings{}, err
	}
	var secs, ver int32
	err := tx.QueryRow(ctx, `SELECT incremental_interval_seconds, version FROM public.sync_settings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`).Scan(&secs, &ver)
	if store.IsNoRows(err) {
		return Settings{IncrementalInterval: DefaultCadence}, nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("sync settings: read: %w", err)
	}
	return Settings{IncrementalInterval: time.Duration(secs) * time.Second, Version: int(ver)}, nil
}

// Set stores the cadence. It takes the Action's step token: the setting has no other writer. fromVersion is
// the Version the caller read; a row that moved since is ErrCadenceStale. An interval outside the bounds is
// ErrCadenceBounds and nothing is written, so the previous value stays.
func (SettingsStore) Set(ctx context.Context, s step.Step, interval time.Duration, fromVersion int) (Settings, error) {
	if err := ValidCadence(interval); err != nil {
		return Settings{}, err
	}
	if err := s.Valid(); err != nil {
		return Settings{}, err
	}
	tx := s.Tx()
	if err := requireTenant(ctx, tx); err != nil {
		return Settings{}, err
	}
	secs := int32(interval / time.Second)
	var cur int32
	err := tx.QueryRow(ctx, `SELECT version FROM public.sync_settings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid FOR UPDATE`).Scan(&cur)
	var row interface{ Scan(dest ...any) error }
	switch {
	case store.IsNoRows(err):
		if fromVersion != 0 {
			return Settings{}, ErrCadenceStale
		}
		row = tx.QueryRow(ctx, `INSERT INTO public.sync_settings (tenant_id, incremental_interval_seconds)
			VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1)
			RETURNING incremental_interval_seconds, version`, secs)
	case err != nil:
		return Settings{}, fmt.Errorf("sync settings: lock: %w", err)
	default:
		if int(cur) != fromVersion {
			return Settings{}, ErrCadenceStale
		}
		row = tx.QueryRow(ctx, `UPDATE public.sync_settings SET incremental_interval_seconds = $1, version = version + 1, updated_at = now()
			WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
			RETURNING incremental_interval_seconds, version`, secs)
	}
	var gs, gv int32
	if err := row.Scan(&gs, &gv); err != nil {
		return Settings{}, fmt.Errorf("sync settings: write: %w", err)
	}
	return Settings{IncrementalInterval: time.Duration(gs) * time.Second, Version: int(gv)}, nil
}
