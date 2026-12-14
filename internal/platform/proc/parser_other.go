//go:build !linux && !windows

package proc

import (
	"errors"
	"io"
)

func startParser(string, ParserLimits, io.Writer) (Parser, error) {
	return nil, errors.New("no parser sandbox exists for this operating system")
}
