package inventory_test

import (
	"os"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// scaleFull is the opt-in switch for the scale tests (T-2008). `make test-scale` sets ADIQ_SCALE_FULL=1 in
// its own job with its own timeout.
func requireScaleFull(t *testing.T) {
	t.Helper()
	if os.Getenv("ADIQ_SCALE_FULL") != "1" {
		t.Skip("scale test: opt-in with ADIQ_SCALE_FULL=1 (make test-scale)")
	}
}

// scaled returns full when ADIQ_SCALE_FULL is set and quick otherwise.
func scaled(full, quick int) int {
	if os.Getenv("ADIQ_SCALE_FULL") != "" {
		return full
	}
	return quick
}

// eachVersion runs fn on every PostgreSQL version under ADIQ_SCALE_FULL (or when ACTIVEDIQ_TEST_PG_VERSIONS
// names the versions explicitly), and on the newest version only otherwise. Both versions double a package
// that is database-bound and sat at the 600 s test timeout (T-1831); the opt-in job (T-2008) keeps both.
func eachVersion(t *testing.T, fn func(t *testing.T, s *storetest.Server)) {
	t.Helper()
	if os.Getenv("ADIQ_SCALE_FULL") != "" || os.Getenv("ACTIVEDIQ_TEST_PG_VERSIONS") != "" {
		storetest.EachVersion(t, fn)
		return
	}
	vs := storetest.Versions()
	t.Setenv("ACTIVEDIQ_TEST_PG_VERSIONS", vs[len(vs)-1])
	storetest.EachVersion(t, fn)
}
