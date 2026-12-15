//go:build linux

package proc

import (
	"slices"
	"testing"
)

func TestChildEnvHoldsOnlyTheTwoRuntimeLimits(t *testing.T) {
	t.Setenv("ACTIVEDIQ_TEST_CANARY", "leak")
	t.Setenv("GOMAXPROCS", "2")
	t.Setenv("GOMEMLIMIT", "1024")
	if got, want := childEnv(), []string{"GOMAXPROCS=2", "GOMEMLIMIT=1024"}; !slices.Equal(got, want) {
		t.Errorf("child environment = %q, want %q", got, want)
	}
}
