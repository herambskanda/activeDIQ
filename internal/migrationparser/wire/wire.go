// Package wire is the framed protocol between the server's parser host and the parser process (ADR-0002
// parser-process amendment). It is the only package of the parser tree the server may import.
//
// A frame is one type byte, a 4-byte big-endian payload length and the payload. The host sends Job, any
// number of Chunk frames and End on the parser's standard input; the parser answers on standard output
// with Hello (before it reads anything), Record frames and finally Done or Error. The length of every
// frame is checked against the maximum of its type before anything is allocated.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Version is the protocol and schema version. Host and parser ship together; any other value is refused.
const Version = 1

// Type is the type byte of a frame.
type Type byte

// The frame types.
const (
	TypeHello  Type = 1 // parser: Hello
	TypeJob    Type = 2 // host: Job
	TypeChunk  Type = 3 // host: raw bytes of the file
	TypeEnd    Type = 4 // host: empty, the file is complete
	TypeRecord Type = 5 // parser: Record
	TypeDone   Type = 6 // parser: Done
	TypeError  Type = 7 // parser: Failure
)

// Payload maxima.
const (
	MaxControl = 4 << 10
	MaxChunk   = 64 << 10
	MaxRecord  = 2 << 20 // a row is at most 1 MiB (spec e2-11 §7); escaping can double it
)

// ErrFrame is a frame that breaks the protocol: unknown type, over its maximum, or cut short.
var ErrFrame = errors.New("wire: bad frame")

func (t Type) max() (int, bool) {
	switch t {
	case TypeHello, TypeJob, TypeDone, TypeError:
		return MaxControl, true
	case TypeEnd:
		return 0, true
	case TypeChunk:
		return MaxChunk, true
	case TypeRecord:
		return MaxRecord, true
	}
	return 0, false
}

// Write writes one frame.
func Write(w io.Writer, t Type, payload []byte) error {
	max, ok := t.max()
	if !ok || len(payload) > max {
		return fmt.Errorf("%w: type %d with %d bytes", ErrFrame, t, len(payload))
	}
	var h [5]byte
	h[0] = byte(t)
	binary.BigEndian.PutUint32(h[1:], uint32(len(payload)))
	if _, err := w.Write(h[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// Read reads one frame. It returns io.EOF only between frames.
func Read(r io.Reader) (Type, []byte, error) {
	var h [5]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, nil, fmt.Errorf("%w: header cut short", ErrFrame)
		}
		return 0, nil, err
	}
	t := Type(h[0])
	max, ok := t.max()
	n := binary.BigEndian.Uint32(h[1:])
	if !ok || uint64(n) > uint64(max) {
		return 0, nil, fmt.Errorf("%w: type %d announces %d bytes", ErrFrame, t, n)
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return 0, nil, fmt.Errorf("%w: payload cut short", ErrFrame)
	}
	return t, p, nil
}
