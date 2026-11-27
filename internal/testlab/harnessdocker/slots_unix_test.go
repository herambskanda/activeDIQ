//go:build !windows

package harnessdocker

import (
	"testing"
	"time"
)

// flock locks belong to an open file, so two acquireSlot calls in one process contend exactly as two
// test processes would.

func TestSlotsCapHoldersAndFreeOnRelease(t *testing.T) {
	dir := t.TempDir()
	a := acquireSlot(dir, 2, 10*time.Millisecond)
	b := acquireSlot(dir, 2, 10*time.Millisecond)

	got := make(chan func(), 1)
	go func() { got <- acquireSlot(dir, 2, 10*time.Millisecond) }()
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
			acquireSlot(dir, 0, time.Hour)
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
	t.Setenv(MaxEnv, "1")

	Acquire()
	Acquire() // the second container of the same process: must not block on the first
	Release()
	other := make(chan func(), 1)
	go func() { other <- acquireSlot(dir, 1, 10*time.Millisecond) }()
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
