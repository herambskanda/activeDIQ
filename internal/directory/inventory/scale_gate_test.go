package inventory_test

import (
	"os"
	"testing"
)

// requireScale skips a test that loads thousands of objects or groups unless ADIQ_SCALE_FULL is set. The
// default package run is about 93 database-heavy tests on two PostgreSQL versions and sat at the 10-minute
// go test timeout (T-1831); the scale tests run in their own opt-in CI job (T-2008).
func requireScale(t *testing.T) {
	t.Helper()
	if os.Getenv("ADIQ_SCALE_FULL") == "" {
		t.Skip("scale test: set ADIQ_SCALE_FULL=1 (separate CI job, T-2008)")
	}
}

// scaled returns full when ADIQ_SCALE_FULL is set and quick otherwise.
func scaled(full, quick int) int {
	if os.Getenv("ADIQ_SCALE_FULL") != "" {
		return full
	}
	return quick
}
