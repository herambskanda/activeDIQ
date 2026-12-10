//go:build !linux && !windows

package parserhost

import "errors"

// SandboxStage is the Linux launcher; there is none on this system.
func SandboxStage([]string) {}

func launch(string, Limits) (child, error) {
	return nil, errors.New("no parser sandbox exists for this operating system")
}
