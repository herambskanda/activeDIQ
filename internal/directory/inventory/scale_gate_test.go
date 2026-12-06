package inventory_test

import (
	"os"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// scaleFull is the opt-in switch for the scale tests (T-2008). `make test-scale` sets ADIQ_SCALE_FULL=1 in
// its own job with its own timeout.
func requireScaleFull(t *testing.T) {
	t.Helper()
	if os.Getenv("ADIQ_SCALE_FULL") == "" {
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

// gateBound names the top-level tests that fitness-search (SE3-SE5) and fitness-reports (RP6, RP8, RP11)
// bind: those gates require a pg16 and a pg18 subtest and clear ACTIVEDIQ_TEST_PG_VERSIONS, so these always
// run on every version. Keep in step with tools/fitness/search/bindings.go and tools/fitness/reports/bindings.go.
var gateBound = map[string]bool{
	"Test_search_scope_matches_read_oracle":                 true,
	"Test_search_text_is_a_bound_parameter":                 true,
	"Test_search_stores_no_secret_attribute":                true,
	"Test_search_work_is_bounded":                           true,
	"Test_search_plan_uses_the_indexes":                     true,
	"Test_search_fuzzy_reads_only_the_tenants_own_postings": true,
	"Test_compiled_scope_matches_read_oracle":               true,
	"Test_derived_columns_match_reference":                  true,
	"Test_dataset_reveals_nothing_outside_scope":            true,
}

// eachVersion (not safe under t.Parallel: it uses t.Setenv; no test here is parallel) runs fn on every PostgreSQL version under ADIQ_SCALE_FULL (or when ACTIVEDIQ_TEST_PG_VERSIONS
// names the versions explicitly), and on the newest version only otherwise. Both versions double a package
// that is database-bound and sat at the 600 s test timeout (T-1831); the opt-in job (T-2008) keeps both.
func eachVersion(t *testing.T, fn func(t *testing.T, s *storetest.Server)) {
	t.Helper()
	if os.Getenv("ADIQ_SCALE_FULL") != "" || os.Getenv("ACTIVEDIQ_TEST_PG_VERSIONS") != "" || gateBound[strings.SplitN(t.Name(), "/", 2)[0]] {
		storetest.EachVersion(t, fn)
		return
	}
	vs := storetest.Versions()
	t.Setenv("ACTIVEDIQ_TEST_PG_VERSIONS", vs[len(vs)-1])
	storetest.EachVersion(t, fn)
}

// Test_makefile_gate_list_matches keeps INVENTORY_GATE_TESTS in tools/ci/ci.mk (the test-inventory and
// test-inventory-gate split, T-1831) equal to gateBound.
func Test_makefile_gate_list_matches(t *testing.T) {
	b, err := os.ReadFile("../../../tools/ci/ci.mk")
	if err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "INVENTORY_GATE_TESTS ="); ok {
			listed = strings.Fields(rest)
		}
	}
	if len(listed) != len(gateBound) {
		t.Fatalf("ci.mk lists %d gate tests, gateBound has %d", len(listed), len(gateBound))
	}
	for _, n := range listed {
		if !gateBound[n] {
			t.Errorf("ci.mk lists %s, which gateBound does not", n)
		}
	}
}
