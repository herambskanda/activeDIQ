// Package parserhost is the server side of the parser process (ADR-0002 parser-process amendment): it
// starts one sandboxed child per job, speaks the framed protocol with it, enforces the limits of spec
// e2-11 §7 and validates every result before the server sees it.
//
// It fails closed. When a limit or an isolation step cannot be applied on this host the job is refused
// with ErrUnavailable; there is no unconfined path. A limit that is hit, a parser that dies and output
// that breaks the schema are a *Breach: the child is killed and the caller aborts the job.
//
// The process itself, its OS sandbox and its limits are internal/platform/proc, the only home of process
// APIs; this package is the only caller of proc.StartParser.
package parserhost

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
	"github.com/skenzeriq/activediq/internal/platform/proc"
)

// Limits of one parser process. A zero field takes the default; the default is also the ceiling, so
// configuration can only lower a limit.
type Limits struct {
	// MemoryBytes is the peak memory of the child. 512 MiB is an estimate [EST] to be set from the lab
	// corpus measurement (spec e2-11 §11 Q3), not a measured value.
	MemoryBytes int64
	// WallTime runs from the first byte handed to the parser to its last result, excluding the time the
	// host waits for the source.
	WallTime time.Duration
	// CPUs is the CPU rate cap.
	CPUs int
	// PIDs is the thread and process cap (Linux). Windows allows one process.
	PIDs int
	// Records is the most items one parse may return.
	Records int
	// OutputBytes is the most record bytes one parse may return.
	OutputBytes int64
}

var ceilings = Limits{MemoryBytes: 512 << 20, WallTime: 30 * time.Minute, CPUs: 2, PIDs: 64, Records: 1_000_000, OutputBytes: 1 << 30}

// DefaultLimits are the defaults, which are also the ceilings.
func DefaultLimits() Limits { return ceilings }

func resolve[T int | int64 | time.Duration](name string, v, ceiling T) (T, error) {
	switch {
	case v == 0:
		return ceiling, nil
	case v < 0 || v > ceiling:
		return 0, fmt.Errorf("parserhost: limit %s: %v is outside 1..%v (a limit can only be lowered)", name, v, ceiling)
	}
	return v, nil
}

func (l Limits) resolved() (out Limits, err error) {
	var errs [6]error
	out.MemoryBytes, errs[0] = resolve("memory", l.MemoryBytes, ceilings.MemoryBytes)
	out.WallTime, errs[1] = resolve("wall_time", l.WallTime, ceilings.WallTime)
	out.CPUs, errs[2] = resolve("cpus", l.CPUs, ceilings.CPUs)
	out.PIDs, errs[3] = resolve("pids", l.PIDs, ceilings.PIDs)
	out.Records, errs[4] = resolve("records", l.Records, ceilings.Records)
	out.OutputBytes, errs[5] = resolve("output_bytes", l.OutputBytes, ceilings.OutputBytes)
	return out, errors.Join(errs[:]...)
}

// The names of what ended a parser. They are the audit reason of the aborted job and carry no value.
const (
	LimitWallTime      = "wall_time"
	LimitMemory        = "memory"
	LimitProcesses     = "processes"
	LimitOutputSize    = "output_size"
	LimitOutputRecords = "output_records"
	OutputInvalid      = "output_invalid"
	ParserDied         = "parser_died"
	ParserRejected     = "parser_rejected"
)

// Breach is the end of a parse that the job does not survive.
type Breach struct {
	Limit string // one of the names above
	// Code and Where are set when Limit is ParserRejected. Both hold only server-owned text and positions
	// (closedFailure): they reach the audit trail.
	Code  string
	Where wire.Location
}

func (b *Breach) Error() string {
	if b.Code != "" {
		return "parserhost: " + b.Limit + ": " + b.Code
	}
	return "parserhost: " + b.Limit
}

var (
	// ErrUnavailable: the sandbox could not be set up on this host, so nothing was parsed.
	ErrUnavailable = errors.New("parserhost: the parser sandbox is not available on this host")
	// ErrJobBusy: the job already has a parser.
	ErrJobBusy = errors.New("parserhost: the job already has a parser running")
	// ErrKind: not a kind the parser process reads.
	ErrKind = errors.New("parserhost: unknown source kind")
)

// BinaryName is the file name Config.Binary must have.
func BinaryName() string { return proc.ParserBinaryName() }

// Config configures a Host.
type Config struct {
	// Binary is the absolute path of the parser binary, named proc.ParserBinaryName(). It is statically
	// linked (CGO_ENABLED=0): on Linux it is the only file in the child's root.
	Binary string
	Limits Limits
	// MaxConcurrent is the most parsers at once; further jobs queue. Zero, or more than the CPU count,
	// is the CPU count.
	MaxConcurrent int
}

// Host starts parser processes. It is safe for concurrent use.
type Host struct {
	binary string
	limits Limits
	slots  chan struct{}

	handshake time.Duration
	launch    func(binary string, l Limits) (child, error) // the sandbox of this OS; tests of the protocol replace it

	mu   sync.Mutex
	busy map[string]bool
}

// New validates the configuration. It starts nothing: call Probe to learn whether this host can.
func New(cfg Config) (*Host, error) {
	if !filepath.IsAbs(cfg.Binary) {
		return nil, errors.New("parserhost: the parser binary needs an absolute path")
	}
	limits, err := cfg.Limits.resolved()
	if err != nil {
		return nil, err
	}
	n := cfg.MaxConcurrent
	if n <= 0 || n > runtime.NumCPU() {
		n = runtime.NumCPU()
	}
	return &Host{binary: cfg.Binary, limits: limits, slots: make(chan struct{}, n), busy: map[string]bool{}, handshake: 30 * time.Second, launch: launch}, nil
}

// child is one sandboxed parser process.
type child interface {
	stdin() io.WriteCloser
	stdout() io.Reader
	// kill ends the process and everything it started. It is safe to call at any time and repeatedly.
	kill()
	// finish kills what is left, reaps the process and removes the group. It returns whether the process
	// exited with status 0, the limit the OS reports as hit ("" for none), and the bounded diagnostic
	// stream.
	finish() (clean bool, limit, diagnostic string, err error)
}

// Admit says whether the importer may be enabled on goos (ADR-0002 parser-process amendment item 4): only
// on Linux and only when probe (Host.Probe) succeeds. The Windows sandbox is refused whatever its calls
// answer, until it has been proven on a Windows host. The error is the stated reason.
func Admit(ctx context.Context, goos string, probe func(context.Context) error) error {
	if goos != "linux" {
		return fmt.Errorf("%w: the sandbox on %s has not been proven", ErrUnavailable, goos)
	}
	return probe(ctx)
}

// Probe starts a sandboxed parser, waits for its greeting and ends it. A nil error means every limit and
// isolation step could be applied now; the error says which one could not.
func (h *Host) Probe(ctx context.Context) error {
	// Asked first: the launcher stage is this program again, so nothing is started for a parser that is not there.
	if _, err := os.Stat(h.binary); err != nil {
		return fmt.Errorf("%w: the parser binary: %w", ErrUnavailable, err)
	}
	c, err := h.start(ctx)
	if err != nil {
		return err
	}
	_ = c.stdin().Close()
	clean, _, diag, err := c.finishAfterEOF()
	if err != nil || !clean {
		return fmt.Errorf("%w: the parser did not exit cleanly: %s %w", ErrUnavailable, diag, err)
	}
	return nil
}

type started struct{ child }

// finishAfterEOF lets the process exit on its own (its output is at its end) before reaping it.
func (s started) finishAfterEOF() (bool, string, string, error) {
	t := time.AfterFunc(10*time.Second, s.kill)
	defer t.Stop()
	_, _ = io.Copy(io.Discard, s.stdout())
	return s.finish()
}

// start launches the child and waits for Hello. Nothing of the file has been sent when it fails.
func (h *Host) start(ctx context.Context) (started, error) {
	c, err := h.launch(h.binary, h.limits)
	if err != nil {
		return started{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	timer := time.AfterFunc(h.handshake, c.kill)
	stop := context.AfterFunc(ctx, c.kill)
	t, p, err := wire.Read(c.stdout())
	timer.Stop()
	stop()
	var hello wire.Hello
	if err != nil || t != wire.TypeHello || wire.Decode(p, &hello) != nil || hello.Version != wire.Version {
		_, _, diag, ferr := c.finish()
		if ctx.Err() != nil {
			return started{}, ctx.Err()
		}
		// No byte of any file reached the child, so the diagnostic text can hold no file content.
		return started{}, fmt.Errorf("%w: the parser sent no greeting: %q %w", ErrUnavailable, diag, errors.Join(err, ferr))
	}
	return started{c}, nil
}

func (h *Host) claim(jobID string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.busy[jobID] {
		return false
	}
	h.busy[jobID] = true
	return true
}

func (h *Host) release(jobID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.busy, jobID)
}

// Run parses one job's file in a fresh parser process. emit receives each record after it passed the
// schema; when Run returns an error the caller discards what emit was given. source.Read must return (its
// deadline is the caller's); Run does not touch source after it returned.
//
// Errors: ErrUnavailable (refused, nothing parsed), *Breach (the job is to be aborted), ctx.Err(), the
// error of source or of emit.
func (h *Host) Run(ctx context.Context, jobID string, parse wire.Job, source io.Reader, emit func(wire.Record) error) error {
	switch parse.Kind {
	case "csv", "xlsx", "html":
	default:
		return ErrKind
	}
	if !h.claim(jobID) {
		return ErrJobBusy
	}
	defer h.release(jobID)
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	case <-ctx.Done():
		return ctx.Err()
	}

	c, err := h.start(ctx)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, c.kill)
	defer stop()

	wall := newStopwatch(h.limits.WallTime, c.kill)
	var sentEnd bool // written by feed before the End frame, read after fed is closed or after Done
	var sourceErr error
	var mu sync.Mutex
	fed := make(chan struct{})
	go func() {
		defer close(fed)
		in := c.stdin()
		defer in.Close()
		parse.Version = wire.Version
		job, err := wire.Encode(parse)
		if err != nil || wire.Write(in, wire.TypeJob, job) != nil {
			return // the child is gone; the reader says why
		}
		buf := make([]byte, wire.MaxChunk)
		defer clear(buf) // plaintext of the file
		for {
			wall.pause()
			n, err := source.Read(buf)
			wall.run()
			if n > 0 && wire.Write(in, wire.TypeChunk, buf[:n]) != nil {
				return
			}
			switch {
			case errors.Is(err, io.EOF):
				mu.Lock()
				sentEnd = true
				mu.Unlock()
				_ = wire.Write(in, wire.TypeEnd, nil)
				return
			case err != nil:
				mu.Lock()
				sourceErr = err
				mu.Unlock()
				c.kill()
				return
			}
		}
	}()
	endSent := func() bool { mu.Lock(); defer mu.Unlock(); return sentEnd }

	runErr := h.collect(c.stdout(), parse.Secrets, endSent, emit)
	wall.stop()
	var clean bool
	var osLimit, diag string
	if runErr == nil {
		clean, osLimit, diag, err = c.finishAfterEOF()
	} else {
		c.kill()
		clean, osLimit, diag, err = c.finish()
	}
	<-fed
	_ = diag // never returned after file bytes were sent: it may quote them

	mu.Lock()
	defer mu.Unlock()
	var emitErr *emitError
	var breach *Breach
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case sourceErr != nil:
		return fmt.Errorf("parserhost: read the source: %w", sourceErr)
	case wall.expired():
		return &Breach{Limit: LimitWallTime}
	case osLimit != "":
		return &Breach{Limit: osLimit}
	case errors.As(runErr, &emitErr):
		return emitErr.err
	case errors.As(runErr, &breach):
		return breach
	case runErr != nil:
		return &Breach{Limit: OutputInvalid}
	case err != nil:
		return fmt.Errorf("parserhost: remove the parser group: %w", err)
	case !clean:
		return &Breach{Limit: ParserDied}
	}
	return nil
}

type emitError struct{ err error }

func (e *emitError) Error() string { return e.err.Error() }

// collect reads results until Done. Every frame is validated before it is used.
func (h *Host) collect(out io.Reader, secrets wire.Secrets, endSent func() bool, emit func(wire.Record) error) error {
	var records int
	var size int64
	for {
		t, p, err := wire.Read(out)
		switch {
		case errors.Is(err, io.EOF):
			return &Breach{Limit: ParserDied}
		case errors.Is(err, wire.ErrFrame):
			return &Breach{Limit: OutputInvalid}
		case err != nil:
			return &Breach{Limit: ParserDied}
		}
		switch t {
		case wire.TypeRecord:
			records++
			size += int64(len(p))
			if records > h.limits.Records {
				return &Breach{Limit: LimitOutputRecords}
			}
			if size > h.limits.OutputBytes {
				return &Breach{Limit: LimitOutputSize}
			}
			r, err := wire.DecodeRecord(p)
			if err != nil {
				return &Breach{Limit: OutputInvalid}
			}
			if err := emit(r); err != nil {
				return &emitError{err}
			}
		case wire.TypeDone:
			var d wire.Done
			if wire.Decode(p, &d) != nil || d.Records != records || !endSent() {
				return &Breach{Limit: OutputInvalid}
			}
			if _, _, err := wire.Read(out); !errors.Is(err, io.EOF) {
				return &Breach{Limit: OutputInvalid}
			}
			return nil
		case wire.TypeError:
			var f wire.Failure
			if wire.Decode(p, &f) != nil || !wire.ValidCode(f.Code) || !f.Where.Valid() {
				return &Breach{Limit: OutputInvalid}
			}
			return closedFailure(f, secrets)
		default:
			return &Breach{Limit: OutputInvalid}
		}
	}
}

// closedFailure is the Breach of a parser's refusal. The parser chose every string of f, so none is passed
// on as it came: the code is mapped to the closed vocabulary, the label to the entry of the job's own
// secret lists, and the archive entry name is dropped. Sheet, row and column are positions.
func closedFailure(f wire.Failure, secrets wire.Secrets) *Breach {
	where := wire.Location{Sheet: f.Where.Sheet, Row: f.Where.Row, Column: f.Where.Column}
	if f.Where.Label != "" {
		label, ok := secrets.Match(f.Where.Label)
		if !ok {
			label = wire.CodeOther
		}
		where.Label = label
	}
	return &Breach{Limit: ParserRejected, Code: wire.ClosedCode(f.Code), Where: where}
}

// diagnostics keeps the first bytes of the child's standard error.
type diagnostics struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

const maxDiagnostic = 4 << 10

func (d *diagnostics) Write(p []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if room := maxDiagnostic - d.buf.Len(); room > 0 {
		d.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

func (d *diagnostics) String() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.buf.String()
}
