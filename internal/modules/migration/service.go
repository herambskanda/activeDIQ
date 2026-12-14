package migration

import (
	"context"
	"crypto/rand"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/audit"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/operation/step"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// Service is the intake entry point for callers (the API handlers, later). It runs the two Actions
// through the operation runner and maps their outcomes to typed errors.
type Service struct {
	Runner *operation.Runner
	DB     *store.DB
	// Authz authorises Upload (asked before a byte is read) and reads that bypass the Actions (the CSV
	// export). Nil denies.
	Authz operation.Authorizer
	// Keys wraps each upload's per-job key under the tenant DEK; Upload and OpenQuarantine need it.
	Keys KeySource
	// Blobs deletes quarantine objects at job end; the TTL sweep and AbortJob need it.
	Blobs QuarantineDeleter
	// Files stores and reads back the quarantine objects of ImportCSV.
	Files QuarantineFiles
	// Audit records the TTL sweep's expiries; the Actions are audited by the Runner.
	Audit audit.Sink
	// Parser runs the sandboxed parser process (*parserhost.Host). Nil refuses every parse.
	Parser ParserRunner
	// QuarantineTTL is how long a job may stay quarantined or running: zero means DefaultQuarantineTTL,
	// and a value above it is refused (down only, spec §2a item 4). Call Validate when composing.
	QuarantineTTL time.Duration
	// Now is the clock; nil is time.Now. Tests inject one.
	Now func() time.Time
	// SweepScheduled is set only by the composition root, after it has registered the periodic TTL sweep
	// (sweep.go). While it is false the importer is off for every tenant, whatever the switch row says:
	// without the sweep an expired job would keep its quota slot and its object (fail closed). Every gated
	// operation asks importerOn, never importerEnabled alone.
	SweepScheduled bool
	// ParserAdmitted is set only by the composition root, after parserhost.Admit passed on this host. While
	// it is false the importer is off for every tenant (ADR-0002 parser-process amendment item 4). The sweep
	// and AbortJob do not ask it, so jobs that already exist are still ended and cleaned up.
	ParserAdmitted bool

	// running holds the cancel function of each parse in this process, by runKey.
	running sync.Map
	// swept holds each tenant.ID whose TTL sweep this process has seeded; ImportCSV refuses the others.
	swept sync.Map
}

// importerOn is the importer's gate: the tenant's switch, a scheduled TTL sweep and an admitted parser.
func (s *Service) importerOn(ctx context.Context, tx store.Tx, tenantID string) (bool, error) {
	if !s.SweepScheduled || !s.ParserAdmitted {
		return false, nil
	}
	return importerEnabled(ctx, tx, tenantID)
}

// Validate refuses a configuration the importer must not start with: a TTL above 24 hours (AC-15b) or
// below one second. The composition root calls it once at start, so a bad value stops the boot.
func (s *Service) Validate() error {
	switch ttl := s.ttl(); {
	case ttl > DefaultQuarantineTTL:
		return ErrTTLAboveDefault
	case ttl < time.Second:
		return fmt.Errorf("%w: the quarantine TTL is under one second", ErrInvalid)
	}
	return nil
}

func (s *Service) ttl() time.Duration {
	if s.QuarantineTTL == 0 {
		return DefaultQuarantineTTL
	}
	return s.QuarantineTTL
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Job is the recorded intake of one source.
type Job struct {
	ID, ProjectID, Actor, SourceKind, State, LimitHit string
	SourceSHA256                                      []byte
	SizeBytes                                         int64
}

func newUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}

func (s *Service) req(t tenant.ID, actor authority.Chain, id operation.ActionID, in any) (operation.Request, error) {
	raw, err := jsonv2.Marshal(in)
	if err != nil {
		return operation.Request{}, err
	}
	op, err := newUUID()
	if err != nil {
		return operation.Request{}, err
	}
	return operation.Request{Tenant: t, Actor: actor, Action: id, Input: raw, Operation: step.OperationID("op-" + op)}, nil
}

// CreateProject creates a project and returns its ID. A caller without migration.import gets
// operation.ErrDenied and a denied audit event.
func (s *Service) CreateProject(ctx context.Context, t tenant.ID, actor authority.Chain, name string) (string, error) {
	rq, err := s.req(t, actor, CreateProjectActionID, CreateProjectInput{Name: name})
	if err != nil {
		return "", err
	}
	res, err := s.Runner.RunStore(ctx, rq)
	if err != nil {
		return "", err
	}
	if len(res.Steps) != 1 {
		return "", errors.New("migration: project create returned no outcome")
	}
	var out ProjectOutcome
	if err := jsonv2.Unmarshal(res.Steps[0].Outcome.Payload, &out); err != nil || out.ProjectID == "" {
		return "", errors.New("migration: project create outcome unreadable")
	}
	return out.ProjectID, nil
}

// SubmitJob records the intake of one source. The size gate runs on in.SizeBytes alone, before the
// source is read: over the limit the job is stored `rejected` with the limit hit and the error is
// ErrSizeLimit (the returned Job is still set). Quota refusals are ErrQuotaUser and ErrQuotaTenant.
func (s *Service) SubmitJob(ctx context.Context, t tenant.ID, actor authority.Chain, in SubmitJobInput) (Job, error) {
	if in.JobID == "" {
		id, err := newUUID()
		if err != nil {
			return Job{}, err
		}
		in.JobID = id
	}
	rq, err := s.req(t, actor, SubmitJobActionID, in)
	if err != nil {
		return Job{}, err
	}
	if _, err := s.Runner.RunStore(ctx, rq); err != nil {
		var pr *operation.PlanRefusal
		switch {
		case errors.Is(err, ErrQuotaUser):
			return Job{}, ErrQuotaUser
		case errors.Is(err, ErrRejectedBudget):
			return Job{}, ErrRejectedBudget
		case errors.Is(err, ErrQuotaTenant):
			return Job{}, ErrQuotaTenant
		case errors.As(err, &pr) && pr.Code == "quota_tenant":
			return Job{}, ErrQuotaTenant
		case errors.As(err, &pr) && pr.Code == "no_such_project":
			return Job{}, ErrNoSuchProject
		}
		return Job{}, err
	}
	var j jobRow
	err = s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var found bool
		j, found, err = getJob(ctx, tx, in.JobID)
		if err == nil && !found {
			err = errors.New("migration: job not found after submit")
		}
		return err
	})
	if err != nil {
		return Job{}, err
	}
	out := Job{ID: j.JobID, ProjectID: j.ProjectID, Actor: j.Actor, SourceKind: j.Kind, State: j.State, LimitHit: j.LimitHit, SourceSHA256: j.SHA, SizeBytes: j.Size}
	if j.State == "rejected" {
		return out, fmt.Errorf("%w: %s", ErrSizeLimit, j.LimitHit)
	}
	return out, nil
}

// RecordFidelity stores the fidelity report and the proposals of a running job. Items are classified
// here, server-side. Errors: ErrNoSuchJob, ErrJobNotRunning, ErrAlreadyRecorded, ErrInvalid.
func (s *Service) RecordFidelity(ctx context.Context, t tenant.ID, actor authority.Chain, in RecordFidelityInput) (FidelityOutcome, error) {
	rq, err := s.req(t, actor, RecordFidelityActionID, in)
	if err != nil {
		return FidelityOutcome{}, err
	}
	res, err := s.Runner.RunStore(ctx, rq)
	if err != nil {
		var pr *operation.PlanRefusal
		switch {
		case errors.Is(err, ErrAlreadyRecorded):
			return FidelityOutcome{}, ErrAlreadyRecorded
		case errors.As(err, &pr) && pr.Code == "no_such_job":
			return FidelityOutcome{}, ErrNoSuchJob
		case errors.As(err, &pr) && pr.Code == "job_not_running":
			return FidelityOutcome{}, ErrJobNotRunning
		case errors.As(err, &pr) && pr.Code == "already_recorded":
			return FidelityOutcome{}, ErrAlreadyRecorded
		case errors.Is(err, operation.ErrInvalid):
			return FidelityOutcome{}, fmt.Errorf("%w: %s", ErrInvalid, err.Error())
		}
		return FidelityOutcome{}, err
	}
	var out FidelityOutcome
	if len(res.Steps) != 1 || jsonv2.Unmarshal(res.Steps[0].Outcome.Payload, &out) != nil {
		return FidelityOutcome{}, errors.New("migration: fidelity record outcome unreadable")
	}
	return out, nil
}

// AbortJob ends an active job at an admin's request: the Action moves it to its final state and destroys its
// key in one transaction; the quarantine object is deleted after. Errors: ErrNoSuchJob, ErrJobNotActive,
// operation.ErrDenied.
func (s *Service) AbortJob(ctx context.Context, t tenant.ID, actor authority.Chain, jobID string) error {
	if s.Blobs == nil {
		return fmt.Errorf("%w: no quarantine store configured", ErrInvalid)
	}
	if err := s.runAbort(ctx, t, actor, jobID, AbortReasonUser); err != nil {
		return err
	}
	s.cancelParse(t, jobID)
	return s.deleteBlob(ctx, t, jobID)
}

func (s *Service) runAbort(ctx context.Context, t tenant.ID, actor authority.Chain, jobID, reason string) error {
	rq, err := s.req(t, actor, AbortJobActionID, AbortJobInput{JobID: jobID, Reason: reason})
	if err != nil {
		return err
	}
	if _, err := s.Runner.RunStore(ctx, rq); err != nil {
		var pr *operation.PlanRefusal
		switch {
		case errors.As(err, &pr) && pr.Code == "no_such_job":
			return ErrNoSuchJob
		case errors.As(err, &pr) && pr.Code == "job_not_active":
			return ErrJobNotActive
		case errors.Is(err, operation.ErrInvalid):
			return fmt.Errorf("%w: %s", ErrInvalid, err.Error())
		}
		return err
	}
	return nil
}

// deleteBlob removes the job's quarantine object and records it. The key is already destroyed, so a
// failure here leaves only unreadable ciphertext; the TTL sweep retries it (orphanBlobJobs), and the error
// is also returned for the caller to log and alert.
func (s *Service) deleteBlob(ctx context.Context, t tenant.ID, jobID string) error {
	if err := s.Blobs.Delete(ctx, t, jobID); err != nil {
		return fmt.Errorf("migration: delete quarantine object: %w", err)
	}
	return s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		return markBlobDeleted(ctx, tx, jobID, s.now())
	})
}

// sweepBatch bounds one sweep of one tenant so a backlog is worked off over several runs, not one long
// transaction.
const sweepBatch = 100

// ttlSweeper is who the audit trail names for an expiry: the product itself, never a console principal.
var ttlSweeper = authority.Chain{Requester: authority.Principal{ID: "migration-ttl-sweep", Kind: authority.System}}

// abortExpired is the TTL sweep of one tenant (spec §2a item 4, AC-15b). Every job still quarantined or
// running past its expiry is ended by expireJob; its parse in this process is cancelled and its
// quarantine object deleted. It is system bookkeeping, not an Action (ADR-0005 rule 10 item 5): nobody
// chooses it, and it can only end a job and destroy its key. A job that could not be ended stays active
// and is picked up by the next sweep. It returns how many jobs it ended and the joined errors.
func (s *Service) abortExpired(ctx context.Context, t tenant.ID) (int, error) {
	if err := s.Validate(); err != nil {
		return 0, err
	}
	if s.Blobs == nil || s.Audit == nil {
		return 0, fmt.Errorf("%w: the sweep needs a quarantine store and the audit trail", ErrInvalid)
	}
	var ids []string
	now := s.now()
	if err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		ids, err = expiredJobs(ctx, tx, t.String(), now, sweepBatch)
		return err
	}); err != nil {
		return 0, err
	}
	var errs []error
	// Objects whose delete failed after their key was shredded (a user abort or an earlier sweep): retry.
	var orphans []string
	if err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		orphans, err = orphanBlobJobs(ctx, tx, t.String(), sweepBatch)
		return err
	}); err != nil {
		return 0, err
	}
	for _, id := range orphans {
		if err := s.deleteBlob(ctx, t, id); err != nil {
			errs = append(errs, err)
		}
	}
	ended := 0
	for _, id := range ids {
		if err := s.expireJob(ctx, t, id, now); errors.Is(err, ErrJobNotActive) {
			continue // ended by someone else since it was listed
		} else if err != nil {
			errs = append(errs, fmt.Errorf("job %s: %w", id, err))
			continue
		}
		ended++
		s.cancelParse(t, id)
		if err := s.deleteBlob(ctx, t, id); err != nil {
			errs = append(errs, err) // the key is gone; the next sweep retries the delete
		}
	}
	return ended, errors.Join(errs...)
}
