//go:build !linux

package confine

// Stage does nothing on this system.
func Stage([]string) {}
