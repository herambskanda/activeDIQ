package sync_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	dsync "github.com/skenzeriq/activediq/internal/directory/sync"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
)

// TestCadenceBounds is acceptance 3: 30 s and 2 h are refused with the bounds in the error, before any
// write, and the edges are accepted.
func TestCadenceBounds(t *testing.T) {
	var noStep step.Step // the zero token: Set refuses on the bounds before it reads the token
	for _, bad := range []time.Duration{0, 30 * time.Second, time.Minute - time.Second, time.Hour + time.Second, 2 * time.Hour, -time.Minute, 90*time.Second + time.Millisecond} {
		err := dsync.ValidCadence(bad)
		if !errors.Is(err, dsync.ErrCadenceBounds) {
			t.Errorf("%s accepted: %v", bad, err)
			continue
		}
		if !strings.Contains(err.Error(), "1m0s") || !strings.Contains(err.Error(), "1h0m0s") {
			t.Errorf("the error does not name the bounds: %v", err)
		}
		// Set refuses before it looks at the step or the database, so nothing is written.
		if _, err := (dsync.SettingsStore{}).Set(context.Background(), noStep, bad, 0); !errors.Is(err, dsync.ErrCadenceBounds) {
			t.Errorf("Set(%s) = %v, want ErrCadenceBounds", bad, err)
		}
	}
	for _, ok := range []time.Duration{time.Minute, 5 * time.Minute, time.Hour} {
		if err := dsync.ValidCadence(ok); err != nil {
			t.Errorf("%s refused: %v", ok, err)
		}
	}
	if err := dsync.ValidCadence(dsync.DefaultCadence); err != nil {
		t.Errorf("the default is out of its own bounds: %v", err)
	}
}

// TestCadenceStoredValue: no row reads as the default; a stored value reads back; the table itself refuses an
// interval outside the bounds, so no other writer can leave the supervisor an unusable value.
func TestCadenceStoredValue(t *testing.T) {
	each(t, func(t *testing.T, e *env) {
		get := func() dsync.Settings {
			var s dsync.Settings
			if err := e.tx(e.a, func(ctx context.Context, tx store.Tx) error {
				var err error
				s, err = dsync.SettingsStore{}.Get(ctx, tx)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return s
		}
		if s := get(); s.IncrementalInterval != 5*time.Minute || s.Version != 0 {
			t.Fatalf("default = %+v", s)
		}
		exec := func(sql string, args ...any) error {
			return e.tx(e.a, func(ctx context.Context, tx store.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err })
		}
		if err := exec(`INSERT INTO public.sync_settings (tenant_id, incremental_interval_seconds)
			VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, 120)`); err != nil {
			t.Fatal(err)
		}
		if s := get(); s.IncrementalInterval != 2*time.Minute || s.Version != 1 {
			t.Fatalf("stored = %+v", s)
		}
		for _, bad := range []int{30, 7200} {
			if err := exec(`UPDATE public.sync_settings SET incremental_interval_seconds = $1`, bad); err == nil {
				t.Fatalf("the table accepted %d s", bad)
			}
		}
		if s := get(); s.IncrementalInterval != 2*time.Minute {
			t.Fatalf("the previous value did not stay: %+v", s)
		}
		// Tenant B has its own default: RLS hides A's row.
		var b dsync.Settings
		if err := e.tx(e.b, func(ctx context.Context, tx store.Tx) error {
			var err error
			b, err = dsync.SettingsStore{}.Get(ctx, tx)
			return err
		}); err != nil || b.Version != 0 {
			t.Fatalf("tenant B sees %+v %v", b, err)
		}
	})
}
