//go:build windows

package harnessdocker

import (
	"context"
	"time"
)

func defaultSlotDir() string { return "" }

// acquireSlot does not limit on Windows: the burst it guards against comes from the Linux factory host.
func acquireSlot(context.Context, string, int, time.Duration, time.Duration) func() { return func() {} }
