//go:build !linux && !windows

package parserhost

import "errors"

func launch(string, Limits) (child, error) {
	return nil, errors.New("no parser sandbox exists for this operating system")
}
