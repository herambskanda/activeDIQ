//go:build !linux

package proc

// Stage does nothing on this system.
func Stage([]string) {}
