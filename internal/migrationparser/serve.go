// Package migrationparser is the code of the parser process (ADR-0002 parser-process amendment): it reads
// one uploaded file from standard input and writes typed records to standard output. It has no network,
// no database, no child process and writes no file; of this repository it imports only its own tree.
package migrationparser

import (
	"errors"
	"fmt"
	"io"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
)

// ParseFunc parses one file format. It reads the file from r and calls emit once per item. A *Rejected
// error is reported to the host with its code and location.
type ParseFunc func(r io.Reader, job wire.Job, emit func(wire.Record) error) error

// Rejected is a parser's typed refusal of a file.
type Rejected struct {
	Code  string
	Where wire.Location
}

func (e *Rejected) Error() string { return "migrationparser: file rejected: " + e.Code }

// Serve speaks the protocol for exactly one job. parsers maps a source kind to its parser.
func Serve(in io.Reader, out io.Writer, parsers map[string]ParseFunc) error {
	send := func(t wire.Type, v any) error {
		p, err := wire.Encode(v)
		if err != nil {
			return err
		}
		return wire.Write(out, t, p)
	}
	if err := send(wire.TypeHello, wire.Hello{Version: wire.Version}); err != nil {
		return err
	}
	t, p, err := wire.Read(in)
	if errors.Is(err, io.EOF) {
		return nil // the host only checked that the parser starts
	}
	if err != nil {
		return err
	}
	var job wire.Job
	if t != wire.TypeJob || wire.Decode(p, &job) != nil || job.Version != wire.Version {
		return fmt.Errorf("%w: the first frame is not a job of this version", wire.ErrFrame)
	}
	body := &chunks{in: in}
	parse, ok := parsers[job.Kind]
	if !ok {
		// The input is drained first, so that the host is never left writing to a closed pipe.
		if _, err := io.Copy(io.Discard, body); err != nil {
			return err
		}
		return send(wire.TypeError, wire.Failure{Code: wire.CodeFormatNotSupported})
	}
	n := 0
	err = parse(body, job, func(r wire.Record) error {
		n++
		return send(wire.TypeRecord, r)
	})
	if _, derr := io.Copy(io.Discard, body); derr != nil {
		return derr
	}
	var rej *Rejected
	switch {
	case errors.As(err, &rej):
		return send(wire.TypeError, wire.Failure{Code: rej.Code, Where: rej.Where})
	case err != nil:
		return err
	}
	return send(wire.TypeDone, wire.Done{Records: n})
}

// chunks reads the file out of the Chunk frames, up to End.
type chunks struct {
	in   io.Reader
	rest []byte
	done bool
}

func (c *chunks) Read(p []byte) (int, error) {
	for len(c.rest) == 0 {
		if c.done {
			return 0, io.EOF
		}
		t, b, err := wire.Read(c.in)
		switch {
		case errors.Is(err, io.EOF):
			return 0, io.ErrUnexpectedEOF
		case err != nil:
			return 0, err
		case t == wire.TypeEnd:
			c.done = true
		case t == wire.TypeChunk:
			c.rest = b
		default:
			return 0, fmt.Errorf("%w: unexpected frame inside the file", wire.ErrFrame)
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}
