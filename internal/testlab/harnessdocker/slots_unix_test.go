//go:build !windows

package harnessdocker

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// flock locks belong to an open file, so two acquireSlot calls in one process contend exactly as two
// test processes would.

func TestSlotsCapHoldersAndFreeOnRelease(t *testing.T) {
	dir := t.TempDir()
	a := mustSlot(t, t.Context(), dir, 2)
	b := mustSlot(t, t.Context(), dir, 2)

	got := make(chan func(), 1)
	go func() { got <- mustSlot(t, t.Context(), dir, 2) }()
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
			mustSlot(t, t.Context(), dir, 0)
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

	mustAcquire(t, t.Context())
	mustAcquire(t, t.Context()) // the second container of the same process: must not block on the first
	Release()
	other := make(chan func(), 1)
	go func() { other <- mustSlot(t, t.Context(), dir, 1) }()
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

// A slot-less go-ahead would let the host-wide cap be exceeded and the container start stall: a wait that
// ends with the context is an error that names the wait, never a no-op slot.
func TestAcquireNeverReturnsWithoutASlot(t *testing.T) {
	dir := t.TempDir()
	held := mustSlot(t, t.Context(), dir, 1)
	defer held()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	release, err := acquireSlot(ctx, dir, 1, 10*time.Millisecond)
	if err == nil || release != nil {
		t.Fatalf("a taken slot returned a go-ahead (release=%v, err=%v)", release != nil, err)
	}
	if !strings.Contains(err.Error(), "PostgreSQL slot") || !strings.Contains(err.Error(), "waited") {
		t.Errorf("the error does not name the wait: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("waited %s past the end of the context", d)
	}
}

// With no deadline at all the wait goes on until the slot is free (no quarter-of-the-deadline cut-off).
func TestAcquireWaitsPastAQuarterOfTheDeadline(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(SlotDirEnv, dir)
	t.Setenv(PoolEnv, "")
	t.Setenv(MaxEnv, "1")
	held := mustSlot(t, t.Context(), dir, 1)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Acquire(ctx) }()
	time.Sleep(1500 * time.Millisecond) // more than deadline/4
	select {
	case err := <-done:
		t.Fatalf("Acquire returned after a quarter of the deadline while the slot was taken: %v", err)
	default:
	}
	held()
	if err := <-done; err != nil {
		t.Fatalf("Acquire did not get the slot once it was free: %v", err)
	}
	Release()
}

func TestUnusableSlotDirIsAnErrorNotNoLimit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if release, err := acquireSlot(t.Context(), filepath.Join(file, "slots"), 1, time.Millisecond); err == nil || release != nil {
		t.Fatalf("an unusable slot directory gave a go-ahead (err=%v)", err)
	}
}

func mustSlot(t *testing.T, ctx context.Context, dir string, n int) func() {
	t.Helper()
	release, err := acquireSlot(ctx, dir, n, 10*time.Millisecond)
	if err != nil {
		t.Error(err)
		return func() {}
	}
	return release
}

func mustAcquire(t *testing.T, ctx context.Context) {
	t.Helper()
	if err := Acquire(ctx); err != nil {
		t.Fatal(err)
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
		if err := Acquire(context.Background()); err != nil {
			panic(err)
		}
		Release()
		return
	}
	dir := t.TempDir()
	t.Setenv(SlotDirEnv, dir)
	t.Setenv(PoolEnv, "")
	t.Setenv(MaxEnv, "1")
	mustAcquire(t, t.Context())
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

// A context with no deadline (go run fitness tools, tools/ci/gotest) must not wait for a slot forever.
func TestAcquireWithoutDeadlineEndsInAnError(t *testing.T) {
	t.Setenv(MaxEnv, "1")
	t.Setenv(SlotDirEnv, t.TempDir())
	held := mustSlot(t, t.Context(), slotDir(), 1)
	defer held()
	old := slotWaitLimit
	slotWaitLimit = 150 * time.Millisecond
	defer func() { slotWaitLimit = old }()
	done := make(chan error, 1)
	go func() { done <- Acquire(context.Background()) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "waited") {
			t.Fatalf("want an error naming the wait, got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Acquire with a deadline-less context did not end")
	}
	slotMu.Lock()
	refs := slotRefs
	slotMu.Unlock()
	if refs != 0 {
		t.Fatalf("a failed Acquire left %d refs", refs)
	}
}

func TestBoundSlotWaitKeepsAnExistingDeadline(t *testing.T) {
	ctx, c := context.WithTimeout(t.Context(), time.Hour)
	defer c()
	got, cancel := boundSlotWait(ctx, time.Second)
	defer cancel()
	want, _ := ctx.Deadline()
	if d, ok := got.Deadline(); !ok || !d.Equal(want) {
		t.Fatalf("deadline changed: %v", d)
	}
	if SlotWaitLimit >= 45*time.Minute {
		t.Fatalf("SlotWaitLimit %s must be below the 45m package timeout", SlotWaitLimit)
	}
}
