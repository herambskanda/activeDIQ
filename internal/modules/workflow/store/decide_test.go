package store

import (
	"errors"
	"slices"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/workflow/requests"
	"github.com/skenzeriq/activediq/internal/platform/operation"
)

func TestSamePlanRefusesStaleAndEmpty(t *testing.T) {
	for _, c := range [][2]string{{"a", "b"}, {"", "b"}, {"", ""}} {
		if err := samePlan(c[0], c[1]); !errors.Is(err, ErrPlanChanged) {
			t.Errorf("samePlan(%q, %q) = %v", c[0], c[1], err)
		}
	}
	if err := samePlan("b", "b"); err != nil {
		t.Error(err)
	}
}

func TestDrainLeavesRunningWorkAlone(t *testing.T) {
	if slices.Contains(drainStates(), string(requests.StateExecuting)) {
		t.Error("executing Requests must not be drained")
	}
	n, err := expireEach([]string{"a", "queued", "b"}, func(id string) error {
		if id == "queued" {
			return operation.ErrExpireNotAwait
		}
		return nil
	})
	if err != nil || n != 2 {
		t.Errorf("expired %d, %v; want 2", n, err)
	}
	boom := errors.New("boom")
	if n, err := expireEach([]string{"a"}, func(string) error { return boom }); !errors.Is(err, boom) || n != 0 {
		t.Errorf("a real failure must abort the drain: %d %v", n, err)
	}
}
