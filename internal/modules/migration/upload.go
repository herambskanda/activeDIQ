package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// QuarantineSink receives the bytes of an upload. The migration module never parses them; a later stage
// scans and releases them. Begin opens the destination of one job.
type QuarantineSink interface {
	Begin(ctx context.Context, tenantID tenant.ID, jobID string) (QuarantineWriter, error)
}

// QuarantineWriter is one quarantined object. Abort discards it and is valid before and after Commit
// (Upload aborts a committed object when the job is then refused).
type QuarantineWriter interface {
	io.Writer
	Commit() error
	Abort() error
}

// UploadInput is one streamed upload. DeclaredSize and DeclaredSHA256 are the caller's claims: the size
// is only used to refuse early, and neither is trusted. A negative DeclaredSize means unknown.
type UploadInput struct {
	ProjectID      string
	SourceKind     SourceKind
	ADMPBuild      string
	DeclaredSize   int64
	DeclaredSHA256 string // optional, hex
	Body           io.Reader
}

// UploadResult is what was recorded. SHA256Matched is false when the caller declared a digest that is not
// the one computed here; the recorded digest is always the computed one.
type UploadResult struct {
	Job           Job
	SHA256Matched bool
}

// Upload streams the body to quarantine behind a hard byte cap and records the job.
//
//   - The cap is the kind's limit, applied with a LimitReader on the stream itself, whatever the declared
//     size or Content-Length says. A stream over it is aborted, discarded, and recorded as rejected.
//   - The SHA-256 of record and the size of record are computed here, while the bytes stream to
//     quarantine. A caller-declared digest is only compared and reported, never stored.
//   - Rejected uploads are bounded per tenant (MaxRejectedPerWindow per RejectedWindow): over the bound
//     the upload is refused with ErrRejectedBudget before any byte is read, and nothing is written.
func (s *Service) Upload(ctx context.Context, t tenant.ID, actor authority.Chain, sink QuarantineSink, in UploadInput) (UploadResult, error) {
	if err := s.Validate(); err != nil {
		return UploadResult{}, err
	}
	max, _ := in.SourceKind.Limit()
	if _, err := SizeGate(in.SourceKind, 0); err != nil {
		return UploadResult{}, err
	}
	if in.Body == nil || sink == nil {
		return UploadResult{}, fmt.Errorf("%w: no body or quarantine", ErrInvalid)
	}
	declared := strings.ToLower(in.DeclaredSHA256)
	if declared != "" {
		if b, err := hex.DecodeString(declared); err != nil || len(b) != sha256.Size {
			return UploadResult{}, fmt.Errorf("%w: declared SHA-256 must be 64 hex characters", ErrInvalid)
		}
	}
	// Admission comes before the first byte is read or a quarantine object opened: who may upload, into
	// which project, with what headroom. SubmitJob re-checks all of it under the lock for the race.
	if err := s.admit(ctx, t, actor, in.ProjectID); err != nil {
		return UploadResult{}, err
	}
	sub := SubmitJobInput{ProjectID: in.ProjectID, SourceKind: string(in.SourceKind), ADMPBuild: in.ADMPBuild}

	// A declared size over the limit is refused before the first read; the job records that size.
	if in.DeclaredSize > max {
		sub.SizeBytes = in.DeclaredSize
		j, err := s.SubmitJob(ctx, t, actor, sub)
		return UploadResult{Job: j}, err
	}

	jobID, err := newUUID()
	if err != nil {
		return UploadResult{}, err
	}
	// The header comes first. Its first bytes are read into memory and checked for a secret column before the
	// quarantine object is opened or a key is made, so a refused file has had no byte written anywhere
	// (spec §6.4a.1, AC-15a). The rest of the stream follows the same capped path as before.
	head := make([]byte, HeaderWindow)
	hn, err := io.ReadFull(in.Body, head)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return UploadResult{}, fmt.Errorf("migration: upload stream: %w", err)
	}
	head = head[:hn]
	defer clear(head) // plaintext of the file's first bytes
	err = CheckSecretHeader(in.SourceKind, head)
	if err != nil {
		var sc *SecretColumnError
		if !errors.As(err, &sc) {
			return UploadResult{}, err
		}
		// A refused secret column is an audited, budgeted event: a rejected job with no byte stored.
		sub.SizeBytes, sub.Refusal, sub.RefusedLabel = int64(hn), RefusalSecretColumn, sc.Label()
		j, subErr := s.SubmitJob(ctx, t, actor, sub)
		if subErr != nil && !errors.Is(subErr, ErrSizeLimit) {
			return UploadResult{Job: j}, subErr // the budget or a quota: the refusal stands, the record did not
		}
		return UploadResult{Job: j}, err
	}
	jk, err := s.newJobKey(ctx, t, jobID)
	if err != nil {
		return UploadResult{}, err
	}
	qw, err := sink.Begin(ctx, t, jobID)
	if err != nil {
		jk.destroy()
		return UploadResult{}, fmt.Errorf("migration: open quarantine: %w", err)
	}
	w := newSealWriter(qw, jk, t, jobID) // owns jk: Commit and Abort destroy it
	h := sha256.New()
	// max+1 bytes at most: reading one more than the limit is what proves the stream is over it.
	n, copyErr := io.Copy(io.MultiWriter(w, h), io.LimitReader(io.MultiReader(bytes.NewReader(head), in.Body), max+1))
	if copyErr != nil {
		_ = w.Abort()
		return UploadResult{}, fmt.Errorf("migration: upload stream: %w", copyErr)
	}
	if n > max {
		_ = w.Abort()
		sub.SizeBytes = n // max+1: "over the limit", the true size is never read
		j, err := s.SubmitJob(ctx, t, actor, sub)
		return UploadResult{Job: j}, err
	}
	if err := w.Commit(); err != nil {
		_ = w.Abort()
		return UploadResult{}, fmt.Errorf("migration: commit quarantine: %w", err)
	}
	sum := h.Sum(nil)
	ttl := s.ttl()
	sub.JobID, sub.SizeBytes, sub.SourceSHA256 = jobID, n, hex.EncodeToString(sum)
	j, err := s.SubmitJob(ctx, t, actor, sub)
	if err != nil {
		_ = w.Abort()
		return UploadResult{Job: j}, err
	}
	// The wrapped key is stored outside the operation kernel so that no kernel table, plan or payload ever
	// holds it (spec §6.4a.6, AC-15). If this fails the job is keyless, and nobody can decrypt its object:
	// delete the object and end the job as the uploader.
	ki := keyInput{Wrapped: jk.wrapped, Version: jk.version, TTL: ttl, ExpiresAt: s.now().Add(ttl)}
	if err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		tid, err := tenantIDOf(ctx, tx)
		if err != nil {
			return err
		}
		return insertJobKey(ctx, tx, tid, jobID, ki)
	}); err != nil {
		_ = w.Abort()
		_ = s.runAbort(ctx, t, actor, jobID, AbortReasonUser)
		return UploadResult{Job: j}, fmt.Errorf("migration: store job key: %w", err)
	}
	return UploadResult{Job: j, SHA256Matched: declared == "" || declared == sub.SourceSHA256}, nil
}

// admit is the pre-read admission check. It is advisory: the Action's Plan and Apply stay authoritative.
// Permission first, so a caller without migration.import learns nothing about projects or quotas; then
// the project, the active-job quotas and the rejected-job bound, all in one tenant transaction.
func (s *Service) admit(ctx context.Context, t tenant.ID, actor authority.Chain, projectID string) error {
	if s.Authz == nil {
		return fmt.Errorf("%w: no authoriser configured", operation.ErrDenied)
	}
	if !uuidRe.MatchString(projectID) {
		return fmt.Errorf("%w: project id malformed", ErrInvalid)
	}
	target := authority.TargetRef{GUID: projectID, Class: TargetClassProject}
	if err := s.Authz.Authorize(authority.WithTenant(ctx, t.String()), actor, PermImport, target, authority.Facts{Exists: true}); err != nil {
		return fmt.Errorf("%w: %w", operation.ErrDenied, err)
	}
	var rejected, tenantN, userN int
	var open, enabled bool
	err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		tid, err := tenantIDOf(ctx, tx)
		if err != nil {
			return err
		}
		if enabled, err = s.importerOn(ctx, tx, tid); err != nil || !enabled {
			return err
		}
		if open, err = projectOpen(ctx, tx, tid, projectID); err != nil || !open {
			return err
		}
		if tenantN, userN, err = activeCounts(ctx, tx, tid, string(actor.Requester.ID)); err != nil {
			return err
		}
		rejected, err = rejectedRecent(ctx, tx, tid)
		return err
	})
	switch {
	case err != nil:
		return err
	case !enabled:
		return ErrImporterDisabled
	case !open:
		return ErrNoSuchProject
	case userN >= MaxActivePerUser:
		return ErrQuotaUser
	case tenantN >= MaxActivePerTenant:
		return ErrQuotaTenant
	case rejected >= MaxRejectedPerWindow:
		return ErrRejectedBudget
	}
	return nil
}
