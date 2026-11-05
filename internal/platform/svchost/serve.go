// Package svchost is the Windows service host for the server role (T-1022, m2-plan WA4). Serve is the
// portable lifecycle core, tested on Linux; svc_windows.go adapts it to the Service Control Manager and
// the Application event log.
package svchost

import (
	"context"
	"errors"
	"time"
)

// ErrStopTimeout is returned when the role did not return within the grace period after a stop request.
var ErrStopTimeout = errors.New("svchost: the server role did not stop within the grace period")

// Serve runs role until it returns or stop is closed. On stop it cancels the role's context and waits up to
// grace for it to return, so a service stop is a clean shutdown (in-flight work drains) but never hangs
// the SCM. A role that returns on its own (nil or error) ends Serve with that result. A context.Canceled
// result after a requested stop is a clean stop, not a failure.
func Serve(role func(context.Context) error, stop <-chan struct{}, grace time.Duration) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- role(ctx) }()
	select {
	case err := <-done:
		return err
	case <-stop:
		cancel()
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case err := <-done:
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		case <-t.C:
			return ErrStopTimeout
		}
	}
}
