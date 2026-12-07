package harnessdocker

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The start deadline (docker run + readiness) counts from the moment the slot is held, not from the
// start of the test: time spent queueing for a slot must not eat into it.
func TestStartDeadlineIsMeasuredFromSlotAcquisition(t *testing.T) {
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	acquire := func(context.Context) error {
		clock = clock.Add(3 * time.Hour) // a long queue for a slot
		return nil
	}
	ctx, cancel, err := acquireForStart(t.Context(), acquire, now)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	got, ok := ctx.Deadline()
	if want := clock.Add(StartTimeout); !ok || !got.Equal(want) {
		t.Fatalf("start deadline = %v (set %v), want %v: slot acquisition + StartTimeout", got, ok, want)
	}
}

func TestStartTimeoutIsTenMinutes(t *testing.T) {
	if StartTimeout != 10*time.Minute {
		t.Fatalf("StartTimeout = %s, want 10m (below the 45m per-package go test timeout)", StartTimeout)
	}
}

// A failed acquisition is the caller's error, the start context is not created and nothing is held.
func TestAcquireForStartFailsWhenNoSlot(t *testing.T) {
	boom := errors.New("no slot")
	ctx, cancel, err := acquireForStart(t.Context(), func(context.Context) error { return boom }, time.Now)
	if !errors.Is(err, boom) || ctx != nil || cancel != nil {
		t.Fatalf("got ctx=%v cancel=%v err=%v, want the acquire error and no context", ctx, cancel != nil, err)
	}
}
