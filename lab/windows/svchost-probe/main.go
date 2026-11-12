//go:build windows

// Command svchost-probe is the lab stand-in for the server role (T-1022): it runs the REAL svchost.Run (SCM
// handler, event log, stop grace) around a role that needs no database or key custody, so the service
// lifecycle can be proved on a Windows lab host before the production key providers exist (T-0527).
// PROBE_MODE: "run" (default) serves until stopped and drains; "fail" returns an error 3 s after start;
// "hang" ignores the stop request, to prove the stop grace and event 202. Lab only; never packaged.
package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/svchost"
)

func main() {
	role := func(ctx context.Context) error {
		switch os.Getenv("PROBE_MODE") {
		case "fail":
			time.Sleep(3 * time.Second)
			return errors.New("probe: injected role failure")
		case "hang":
			time.Sleep(10 * time.Minute)
			return nil
		}
		<-ctx.Done()
		time.Sleep(200 * time.Millisecond) // a drain
		return nil
	}
	os.Exit(svchost.Run(role))
}
