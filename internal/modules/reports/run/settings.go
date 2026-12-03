package run

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// Retention bounds in days (spec §8.1). DefaultRetentionDays is what a tenant with no setting gets.
const (
	MinRetentionDays     = 1
	MaxRetentionDays     = 30
	DefaultRetentionDays = 7
)

// ResultRetention is the install default; a tenant's setting overrides it (Settings.Retention).
const ResultRetention = DefaultRetentionDays * 24 * time.Hour

var (
	// ErrRetentionRange is a retention outside MinRetentionDays..MaxRetentionDays.
	ErrRetentionRange = errors.New("reports: retention must be 1 to 30 days")
	// ErrSettingsStale means the row moved since the plan read it.
	ErrSettingsStale = errors.New("reports: settings changed since the preview")
)

// Settings are the tenant's report settings. Version 0 is the install default (no row).
type Settings struct {
	RetentionDays int
	Version       int
}

// Retention is how long a finished run's result and its exports are kept.
func (s Settings) Retention() time.Duration { return time.Duration(s.RetentionDays) * 24 * time.Hour }

// ValidateRetentionDays refuses a value outside 1 to 30.
func ValidateRetentionDays(d int) error {
	if d < MinRetentionDays || d > MaxRetentionDays {
		return fmt.Errorf("%w: got %d", ErrRetentionRange, d)
	}
	return nil
}

// SettingsStore reads and writes report_settings in the caller's transaction (tenant from app.tenant_id,
// enforced again by row-level security). The only writer is the reports.retention.set Action.
type SettingsStore struct{}

// Get returns the tenant's settings, or the default (Version 0) when none were written.
func (SettingsStore) Get(ctx context.Context, tx store.Tx) (Settings, error) {
	var days, ver int32
	err := tx.QueryRow(ctx, `SELECT retention_days, version FROM public.report_settings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`).Scan(&days, &ver)
	if store.IsNoRows(err) {
		return Settings{RetentionDays: DefaultRetentionDays}, nil
	}
	if err != nil {
		return Settings{}, fmt.Errorf("report settings: read: %w", err)
	}
	return Settings{RetentionDays: int(days), Version: int(ver)}, nil
}

// SetRetention writes the retention days. It takes the Action's step token. fromVersion is the version the
// plan read; if the row has moved, it returns ErrSettingsStale and writes nothing.
func (SettingsStore) SetRetention(ctx context.Context, s step.Step, days, fromVersion int) (Settings, error) {
	if err := s.Valid(); err != nil {
		return Settings{}, err
	}
	if err := ValidateRetentionDays(days); err != nil {
		return Settings{}, err
	}
	tx := s.Tx()
	var cur int32
	err := tx.QueryRow(ctx, `SELECT version FROM public.report_settings
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid FOR UPDATE`).Scan(&cur)
	switch {
	case store.IsNoRows(err):
		if fromVersion != 0 {
			return Settings{}, ErrSettingsStale
		}
		var tid string
		if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('app.tenant_id', true), '')`).Scan(&tid); err != nil || tid == "" {
			return Settings{}, errors.New("report settings: no tenant context")
		}
		_, err := tx.Exec(ctx, `INSERT INTO public.report_settings (tenant_id, retention_days, version, updated_at)
			VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1, 1, now())`, days)
		if err != nil {
			return Settings{}, fmt.Errorf("report settings: write: %w", err)
		}
		return Settings{RetentionDays: days, Version: 1}, nil
	case err != nil:
		return Settings{}, fmt.Errorf("report settings: lock: %w", err)
	}
	if int(cur) != fromVersion {
		return Settings{}, ErrSettingsStale
	}
	if _, err := tx.Exec(ctx, `UPDATE public.report_settings SET retention_days = $1, version = version + 1, updated_at = now()
		WHERE tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid`, days); err != nil {
		return Settings{}, fmt.Errorf("report settings: write: %w", err)
	}
	return Settings{RetentionDays: days, Version: fromVersion + 1}, nil
}

// RetentionIn reads the tenant's retention in the caller's transaction.
func RetentionIn(ctx context.Context, tx store.Tx) (time.Duration, error) {
	s, err := SettingsStore{}.Get(ctx, tx)
	if err != nil {
		return 0, err
	}
	return s.Retention(), nil
}
