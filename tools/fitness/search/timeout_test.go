package main

import (
	"context"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/tools/fitness/internal/boundtest"
)

func TestSE6BindingCarriesAnExplicitTimeout(t *testing.T) {
	n := 0
	for _, b := range defaultBindings {
		if b.Check == "SE6" {
			n++
			if b.Timeout != 100*time.Minute {
				t.Errorf("SE6 %s timeout = %v, want 100m (its run takes about 76 minutes; go test's default is 10)", b.Name, b.Timeout)
			}
		} else if b.Timeout != 0 {
			t.Errorf("%s %s sets a timeout; only SE6 needs one", b.Check, b.Name)
		}
	}
	if n == 0 {
		t.Fatal("no SE6 binding")
	}
}

func TestRunBindingsPassesTheBindingTimeoutToTheRunner(t *testing.T) {
	root := bindingTree(t, "internal/directory/inventory:Test_bounded")
	var got time.Duration = -1
	run := func(ctx context.Context, _ string, _ []string, _ []string) ([]byte, error) {
		got = boundtest.TimeoutFrom(ctx)
		return nil, nil
	}
	bs := []binding{{Check: "SE5", Name: "Test_bounded", Pkg: "./internal/directory/inventory", Landed: true, Owner: "T", Timeout: 7 * time.Minute, What: "w"}}
	if _, _, _, err := runBindings(context.Background(), root, bs, false, run); err != nil {
		t.Fatal(err)
	}
	if got != 7*time.Minute {
		t.Fatalf("runner saw timeout %v, want 7m", got)
	}
	bs[0].Timeout = 0
	if _, _, _, err := runBindings(context.Background(), root, bs, false, run); err != nil {
		t.Fatal(err)
	}
	if got != 0 {
		t.Fatalf("zero binding timeout must reach the runner as zero, got %v", got)
	}
}
