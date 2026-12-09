package migration

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/keys"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The per-job quarantine key (spec e2-11 §6.4a.6, ADR-0002 parser amendment, AC-15).
//
// Each quarantine object is encrypted under a random 256-bit key made in this process for that one job. The
// key is kept only wrapped, in migration_job_keys, sealed by the tenant DEK with the job id in the
// associated data (keys.Seal: no new cryptography), and in memory while the stream is written or read.
// Destroying the job's key row makes a retained ciphertext copy unreadable: that is the crypto-shred.
//
// The object is a sequence of frames, each one keys.Seal under the job key, so a 4 GiB object is never held
// whole. A frame is bound to its position (the sequence number is in the associated data) and the last one
// is marked final, so reordering, dropping or cutting frames is detected at read.

// Errors of the job key.
var (
	ErrJobExpired       = errors.New("migration: the job's quarantine TTL has passed; the quarantine object cannot be read")
	ErrJobKeyDestroyed  = errors.New("migration: the job key is destroyed; the quarantine object cannot be read")
	ErrQuarantineFormat = errors.New("migration: the quarantine object is damaged or truncated")
	ErrTTLAboveDefault  = errors.New("migration: the quarantine TTL may be lowered, never raised above 24 hours")
)

const (
	// DefaultQuarantineTTL is the TTL a job gets when none is configured, and the most it may ever be
	// (spec §2a item 4: configurable down only). migration_job_keys CHECKs the same bound.
	DefaultQuarantineTTL = 24 * time.Hour

	frameSize     = 64 << 10 // plaintext bytes per frame
	frameOverhead = 64       // upper bound of the keys.Seal header and tag
	jobKeyTable   = "migration_job_keys"
	frameTable    = "migration_quarantine"
	jobKeySize    = keys.DEKSize
	frameMore     = byte(0)
	frameFinal    = byte(1)
)

func frameCtx(t tenant.ID, jobID string, seq uint64, final bool) keys.Context {
	col := "frame"
	if final {
		col = "final"
	}
	return keys.Context{Tenant: t, Table: frameTable, Row: jobID + "/" + strconv.FormatUint(seq, 10), Column: col, Version: 1}
}

func wrapContext(t tenant.ID, jobID string, version uint32) keys.Context {
	return keys.Context{Tenant: t, Table: jobKeyTable, Row: jobID, Column: "key_wrapped", Version: version}
}

// KeySource gives a tenant's data-encryption key (keys.KeySource implements it). Version 0 asks for the
// active version.
type KeySource interface {
	DEK(ctx context.Context, tx store.Tx, tid tenant.ID, version uint32) (keys.DEK, error)
}

// QuarantineDeleter removes a job's quarantine object. It is idempotent: deleting an object that is gone is
// not an error. The crypto-shred does not depend on it succeeding (the key is already destroyed).
type QuarantineDeleter interface {
	Delete(ctx context.Context, tenantID, jobID string) error
}

// jobKey is the new key of one upload: the live per-job DEK and the wrapped form to store.
type jobKey struct {
	dek     keys.DEK
	wrapped []byte
	version uint32
}

// newJobKey makes the job's key and wraps it under the tenant's active DEK, before a quarantine object is
// opened: a tenant with no usable key refuses the upload with nothing written.
func (s *Service) newJobKey(ctx context.Context, t tenant.ID, jobID string) (*jobKey, error) {
	if s.Keys == nil {
		return nil, fmt.Errorf("%w: no key source configured", ErrInvalid)
	}
	raw := make([]byte, jobKeySize)
	defer clear(raw)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("migration: job key: %w", err)
	}
	jk := &jobKey{}
	err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		tdek, err := s.Keys.DEK(ctx, tx, t, 0)
		if err != nil {
			return err
		}
		defer tdek.Destroy()
		jk.version = tdek.Version
		jk.wrapped, err = keys.Seal(tdek, wrapContext(t, jobID, tdek.Version), raw)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("migration: wrap job key: %w", err)
	}
	// DEKFromBytes takes its argument and zeroes it, so give it a copy.
	if jk.dek, err = keys.DEKFromBytes(1, append([]byte(nil), raw...)); err != nil {
		return nil, fmt.Errorf("migration: job key: %w", err)
	}
	return jk, nil
}

func (k *jobKey) destroy() { k.dek.Destroy() }

// sealWriter is the QuarantineWriter the Upload hands the stream to: it encrypts each frame under the job
// key and passes the ciphertext to the real quarantine writer. Commit writes the final frame.
type sealWriter struct {
	inner QuarantineWriter
	key   *jobKey
	tid   tenant.ID
	jobID string
	buf   []byte
	seq   uint64
	err   error
}

func newSealWriter(inner QuarantineWriter, k *jobKey, t tenant.ID, jobID string) *sealWriter {
	return &sealWriter{inner: inner, key: k, tid: t, jobID: jobID, buf: make([]byte, 0, frameSize+1)}
}

func (w *sealWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	n := len(p)
	for len(p) > 0 {
		room := frameSize + 1 - len(w.buf) // one byte more than a frame, so the last frame is always final
		take := min(room, len(p))
		w.buf = append(w.buf, p[:take]...)
		p = p[take:]
		if len(w.buf) > frameSize {
			if w.err = w.emit(w.buf[:frameSize], false); w.err != nil {
				return 0, w.err
			}
			w.buf = append(w.buf[:0], w.buf[frameSize:]...)
		}
	}
	return n, nil
}

func (w *sealWriter) emit(plain []byte, final bool) error {
	ct, err := keys.Seal(w.key.dek, frameCtx(w.tid, w.jobID, w.seq, final), plain)
	if err != nil {
		return fmt.Errorf("migration: seal quarantine frame: %w", err)
	}
	var hdr [5]byte
	if final {
		hdr[0] = frameFinal
	}
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(ct)))
	if _, err := w.inner.Write(append(hdr[:], ct...)); err != nil {
		return err
	}
	w.seq++
	return nil
}

func (w *sealWriter) Commit() error {
	if w.err != nil {
		return w.err
	}
	if w.err = w.emit(w.buf, true); w.err != nil {
		return w.err
	}
	clear(w.buf)
	w.buf = nil
	defer w.key.destroy()
	return w.inner.Commit()
}

func (w *sealWriter) Abort() error {
	clear(w.buf)
	w.buf = nil
	w.key.destroy()
	return w.inner.Abort()
}

// unsealReader decrypts a quarantine object frame by frame. It returns ErrQuarantineFormat for a damaged,
// reordered or truncated object and never plaintext of a frame that failed to authenticate.
type unsealReader struct {
	src   io.Reader
	dek   keys.DEK
	tid   tenant.ID
	jobID string
	seq   uint64
	out   []byte
	done  bool
	err   error
}

func (r *unsealReader) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.done {
			return 0, io.EOF
		}
		r.err = r.next()
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

func (r *unsealReader) next() error {
	var hdr [5]byte
	if _, err := io.ReadFull(r.src, hdr[:]); err != nil {
		return fmt.Errorf("%w: %v", ErrQuarantineFormat, err) // an object cut before its final frame
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	if hdr[0] > frameFinal || n > frameSize+frameOverhead {
		return ErrQuarantineFormat
	}
	ct := make([]byte, n)
	if _, err := io.ReadFull(r.src, ct); err != nil {
		return fmt.Errorf("%w: %v", ErrQuarantineFormat, err)
	}
	final := hdr[0] == frameFinal
	pt, err := keys.Open(r.dek, frameCtx(r.tid, r.jobID, r.seq, final), ct)
	if err != nil {
		return ErrQuarantineFormat
	}
	r.seq++
	r.out, r.done = pt, final
	if final {
		// Nothing may follow the final frame: bytes appended to an object are damage, not data.
		var extra [1]byte
		if _, err := io.ReadFull(r.src, extra[:]); err != io.EOF {
			clear(pt)
			r.out = nil
			return ErrQuarantineFormat
		}
	}
	return nil
}

// unsealCloser destroys the job key when the reader is closed.
type unsealCloser struct {
	*unsealReader
}

func (c unsealCloser) Close() error {
	c.dek.Destroy()
	clear(c.out)
	return nil
}

// OpenQuarantine returns the plaintext of one job's quarantine object, read from ciphertext. It is the
// server-internal path to the parser host: it is not an operation and has no HTTP route. It fails with
// ErrJobKeyDestroyed once the job's key is destroyed, whoever holds a copy of the ciphertext. The caller
// closes the reader, which zeroes the key.
func (s *Service) OpenQuarantine(ctx context.Context, t tenant.ID, jobID string, ciphertext io.Reader) (io.ReadCloser, error) {
	if s.Keys == nil {
		return nil, fmt.Errorf("%w: no key source configured", ErrInvalid)
	}
	if !uuidRe.MatchString(jobID) {
		return nil, fmt.Errorf("%w: job id malformed", ErrInvalid)
	}
	var out keys.DEK
	err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		wrapped, version, expiresAt, found, err := getJobKey(ctx, tx, jobID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNoSuchJob
		}
		if len(wrapped) == 0 {
			return ErrJobKeyDestroyed
		}
		if !s.now().Before(expiresAt) {
			return ErrJobExpired // the TTL holds from its instant, not from the next sweep
		}
		tdek, err := s.Keys.DEK(ctx, tx, t, version)
		if err != nil {
			return err
		}
		defer tdek.Destroy()
		raw, err := keys.Open(tdek, wrapContext(t, jobID, version), wrapped)
		if err != nil {
			return err
		}
		out, err = keys.DEKFromBytes(1, raw)
		return err
	})
	if err != nil {
		return nil, err
	}
	return unsealCloser{&unsealReader{src: ciphertext, dek: out, tid: t, jobID: jobID}}, nil
}
