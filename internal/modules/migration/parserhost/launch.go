package parserhost

import (
	"io"

	"github.com/skenzeriq/activediq/internal/platform/proc"
)

// confined is the OS sandbox of platform/proc as a child.
type confined struct {
	p    proc.Parser
	diag *diagnostics
}

func (c confined) stdin() io.WriteCloser { return c.p.Stdin() }
func (c confined) stdout() io.Reader     { return c.p.Stdout() }
func (c confined) kill()                 { c.p.Kill() }

func (c confined) finish() (clean bool, limit, diagnostic string, err error) {
	clean, hit, err := c.p.Finish()
	switch hit {
	case proc.HitMemory:
		limit = LimitMemory
	case proc.HitProcesses:
		limit = LimitProcesses
	}
	return clean, limit, c.diag.String(), err
}

func launch(binary string, l Limits) (child, error) {
	diag := &diagnostics{}
	p, err := proc.StartParser(binary, proc.ParserLimits{MemoryBytes: l.MemoryBytes, CPUs: l.CPUs, PIDs: l.PIDs}, diag)
	if err != nil {
		return nil, err
	}
	return confined{p, diag}, nil
}
