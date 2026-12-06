package svchost

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestStopCancelsRoleAndWaitsForIt(t *testing.T) {
	drained := false
	role := func(ctx context.Context) error {
		<-ctx.Done()
		time.Sleep(20 * time.Millisecond) // draining
		drained = true
		return nil
	}
	stop := make(chan struct{})
	close(stop)
	if err := Serve(role, stop, time.Second); err != nil {
		t.Fatal(err)
	}
	if !drained {
		t.Fatal("Serve returned before the role finished draining")
	}
}

func TestCanceledAfterStopIsClean(t *testing.T) {
	role := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	stop := make(chan struct{})
	close(stop)
	if err := Serve(role, stop, time.Second); err != nil {
		t.Fatalf("clean stop reported as failure: %v", err)
	}
}

func TestRoleFailureEndsServe(t *testing.T) {
	boom := errors.New("boom")
	err := Serve(func(context.Context) error { return boom }, make(chan struct{}), time.Second)
	if !errors.Is(err, boom) {
		t.Fatalf("got %v", err)
	}
}

func TestHungRoleTimesOut(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	role := func(context.Context) error { <-release; return nil }
	stop := make(chan struct{})
	close(stop)
	if err := Serve(role, stop, 50*time.Millisecond); !errors.Is(err, ErrStopTimeout) {
		t.Fatalf("got %v", err)
	}
}
