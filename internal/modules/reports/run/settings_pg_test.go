package run_test

import (
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// setRetention writes the setting the way the Action does not (the Action has its own kernel test in
// package reports); the run path only reads it.
func (e *env) setRetention(days int) {
	e.t.Helper()
	if err := e.ownerExec(`INSERT INTO public.report_settings (tenant_id, retention_days)
		VALUES (NULLIF(current_setting('app.tenant_id', true), '')::uuid, $1)`, days); err != nil {
		e.t.Fatal(err)
	}
}

// AC1: with the setting at 14 days, a finished run expires at finished_at + 14 days (the 7-day default is
// covered by the existing expiry tests, which use run.ResultRetention).
func TestRunExpiryFollowsTenantRetention(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.setRetention(14)
		r2 := e.create(alice, `{}`)
		e.work()
		got := e.get(r2.ID)
		if got.FinishedAt == nil || got.ExpiresAt == nil || !got.ExpiresAt.Equal(got.FinishedAt.Add(14*24*time.Hour)) {
			t.Fatalf("14 days: finished %v expires %v", got.FinishedAt, got.ExpiresAt)
		}
	})
}
