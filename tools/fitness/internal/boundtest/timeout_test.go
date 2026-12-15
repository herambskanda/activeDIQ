package boundtest

import (
	"context"
	"slices"
	"testing"
	"time"
)

func TestTimeoutArgvOnlyWhenSet(t *testing.T) {
	if a := goTestArgs(0, []string{"./p"}, []string{"TestA"}); slices.Contains(a, "-timeout") {
		t.Fatalf("zero timeout must leave go test's default, got %v", a)
	}
	a := goTestArgs(100*time.Minute, []string{"./p"}, []string{"TestA"})
	i := slices.Index(a, "-timeout")
	if i < 0 || a[i+1] != "1h40m0s" {
		t.Fatalf("want -timeout 1h40m0s, got %v", a)
	}
	if a[len(a)-1] != "./p" {
		t.Fatalf("packages must stay last: %v", a)
	}
}

func TestRunHandsTheGroupsLongestTimeoutToTheRunner(t *testing.T) {
	got := map[string]time.Duration{}
	run := func(ctx context.Context, _ string, pkgs, _ []string) ([]byte, error) {
		got[pkgs[0]] = TimeoutFrom(ctx)
		return nil, nil
	}
	tests := []Test{
		{Name: "TestA", Pkgs: []string{"./a"}, Timeout: 20 * time.Minute},
		{Name: "TestB", Pkgs: []string{"./a"}, Timeout: 100 * time.Minute},
		{Name: "TestC", Pkgs: []string{"./c"}},
	}
	if _, err := Run(context.Background(), ".", tests, run); err != nil {
		t.Fatal(err)
	}
	if got["./a"] != 100*time.Minute || got["./c"] != 0 {
		t.Fatalf("timeouts per group: %v", got)
	}
}
