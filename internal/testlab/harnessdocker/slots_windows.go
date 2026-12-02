//go:build windows

package harnessdocker

import "time"

func defaultSlotDir() string { return "" }

// acquireSlot does not limit on Windows: the burst it guards against comes from the Linux factory host.
func acquireSlot(string, int, time.Duration) func() { return func() {} }
