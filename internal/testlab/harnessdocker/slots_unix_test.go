//go:build !windows

package harnessdocker

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// flock locks belong to an open file, so two acquireSlot calls in one process contend exactly as two
// test processes would.

func TestSlotsCapHoldersAndFreeOnRelease(t *testing.T) {
	dir := t.TempDir()
	a := acquireSlot(t.Context(), dir, 2, 10*time.Millisecond, time.Hour)
	b := acquireSlot(t.Context(), dir, 2, 10*time.Millisecond, time.Hour)

	got := make(chan func(), 1)
	go func() { got <- acquireSlot(t.Context(), dir, 2, 10*time.Millisecond, time.Hour) }()
	select {
	case <-got:
		t.Fatal("a third holder got a slot while both of 2 were taken")
	case <-time.After(200 * time.Millisecond):
	}
	a()
	select {
	case c := <-got:
		c()
	case <-time.After(5 * time.Second):
		t.Fatal("the waiter did not get the slot that was given back")
	}
	b()
}

func TestSlotsZeroMeansNoLimit(t *testing.T) {
	dir := t.TempDir()
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5; i++ {
			acquireSlot(t.Context(), dir, 0, time.Hour, time.Hour)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("max 0 blocked; it must mean no limit")
	}
}

// A process holds one slot however many containers it runs, so PG16 + PG18 in one package never
// waits on itself; the slot goes back only when the last Release undoes the first Acquire.
func TestAcquireNestsPerProcess(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(SlotDirEnv, dir)
	t.Setenv(PoolEnv, "") // the merge gate runs this with a pool of its own, which would move the slots
	t.Setenv(MaxEnv, "1")

	Acquire(t.Context())
	Acquire(t.Context()) // the second container of the same process: must not block on the first
	Release()
	other := make(chan func(), 1)
	go func() { other <- acquireSlot(t.Context(), dir, 1, 10*time.Millisecond, time.Hour) }()
	select {
	case <-other:
		t.Fatal("the slot was given back while the process still had a container")
	case <-time.After(200 * time.Millisecond):
	}
	Release()
	select {
	case r := <-other:
		r()
	case <-time.After(5 * time.Second):
		t.Fatal("the slot was not given back after the last Release")
	}
	Release() // an extra Release is a no-op
}

func TestMaxSlotsFromEnv(t *testing.T) {
	for v, want := range map[string]int{"": defaultMax, "5": 5, "0": 0, "-1": defaultMax, "x": defaultMax} {
		t.Setenv(MaxEnv, v)
		if got := maxSlots(); got != want {
			t.Errorf("%s=%q: got %d, want %d", MaxEnv, v, got, want)
		}
	}
}

func TestSlotWaitIsBounded(t *testing.T) {
	dir := t.TempDir()
	held := acquireSlot(t.Context(), dir, 1, 10*time.Millisecond, time.Hour)
	defer held()
	start := time.Now()
	acquireSlot(t.Context(), dir, 1, 10*time.Millisecond, 300*time.Millisecond)()
	if d := time.Since(start); d < 300*time.Millisecond || d > 10*time.Second {
		t.Fatalf("waited %s for a taken slot with a bound of 300ms", d)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	acquireSlot(ctx, dir, 1, 10*time.Millisecond, time.Hour)()
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("waited %s past the end of the context", d)
	}
}

func TestNamedPoolHasSlotsOfItsOwn(t *testing.T) {
	t.Setenv(SlotDirEnv, "/x/slots")
	for pool, want := range map[string]string{"": "/x/slots", "gate": "/x/slots-gate", "../up": "/x/slots"} {
		t.Setenv(PoolEnv, pool)
		if got := slotDir(); got != want {
			t.Errorf("%s=%q: %q, want %q", PoolEnv, pool, got, want)
		}
	}
}

// A process that holds the only slot and runs another process which wants one must not wait for itself, also
// through a process in between (go run, go test). The child may wait an hour, so only sharing can end it.
func TestChildOfASlotHolderDoesNotWait(t *testing.T) {
	if os.Getenv("ACTIVEDIQ_SLOT_TEST_CHILD") != "" {
		Acquire(context.Background())
		Release()
		return
	}
	dir := t.TempDir()
	t.Setenv(SlotDirEnv, dir)
	t.Setenv(PoolEnv, "")
	t.Setenv(MaxEnv, "1")
	t.Setenv(WaitEnv, "1h")
	Acquire(t.Context())
	defer Release()
	for name, argv := range map[string][]string{
		"child":      {os.Args[0], "-test.run=^" + t.Name() + "$"},
		"grandchild": {"/bin/sh", "-c", `"$0" -test.run="^$1\$"; exit $?`, os.Args[0], t.Name()},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = append(os.Environ(), "ACTIVEDIQ_SLOT_TEST_CHILD=1")
		cmd.WaitDelay = time.Second
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil || strings.Contains(string(out), "without a PostgreSQL slot") || strings.Contains(string(out), "no tests to run") {
			t.Errorf("%s of the holder: %v\n%s", name, err, out)
		}
	}
}
