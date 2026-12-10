package migration

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
	"github.com/skenzeriq/activediq/internal/modules/migration/parserhost"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// ParserRunner parses a file outside this process: *parserhost.Host in the product. This module never
// parses a byte of an imported file itself (AC-11).
type ParserRunner interface {
	Run(ctx context.Context, jobID string, parse wire.Job, source io.Reader, emit func(wire.Record) error) error
}

// ParseJob hands one job's quarantined file to a parser process and gives emit each item it returns,
// schema-checked. ciphertext is the job's quarantine object. When it
// returns an error the caller discards the items it was given.
//
// A job that ends while it is being parsed (an abort or the TTL sweep) returns ErrJobNotActive. In this
// process that also cancels the parse; a job ended from elsewhere is caught by the check after it.
//
// A parser that hit a limit, died or answered outside the schema ends the job: it is aborted, its key
// destroyed and its object deleted, and migration.job.aborted carries the limit's name as the reason; the
// *parserhost.Breach is returned. When the sandbox cannot be applied on this host the error is
// parserhost.ErrUnavailable: nothing was parsed and the job stays as it was.
func (s *Service) ParseJob(ctx context.Context, t tenant.ID, actor authority.Chain, jobID string, ciphertext io.Reader, emit func(Item) error) error {
	return s.parse(ctx, t, actor, jobID, false, ciphertext, emit)
}

// parse is ParseJob; with columns it asks for the header columns instead of the rows.
func (s *Service) parse(ctx context.Context, t tenant.ID, actor authority.Chain, jobID string, columns bool, ciphertext io.Reader, emit func(Item) error) error {
	if s.Parser == nil {
		return fmt.Errorf("%w: no parser host configured", parserhost.ErrUnavailable)
	}
	if s.Blobs == nil {
		return fmt.Errorf("%w: no quarantine store configured", ErrInvalid)
	}
	if !uuidRe.MatchString(jobID) {
		return fmt.Errorf("%w: job id malformed", ErrInvalid)
	}
	if s.Authz == nil {
		return fmt.Errorf("%w: no authoriser configured", operation.ErrDenied)
	}
	target := authority.TargetRef{GUID: jobID, Class: TargetClassJob}
	if err := s.Authz.Authorize(authority.WithTenant(ctx, t.String()), actor, PermImport, target, authority.Facts{Exists: true}); err != nil {
		return fmt.Errorf("%w: %w", operation.ErrDenied, err)
	}
	// Registered before the state is read, so an end between the read and the run still cancels it.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	key := runKey{t, jobID}
	if _, busy := s.running.LoadOrStore(key, cancel); busy {
		return parserhost.ErrJobBusy
	}
	defer s.running.Delete(key)
	var job jobRow
	var found, enabled bool
	if err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		tid, err := tenantIDOf(ctx, tx)
		if err != nil {
			return err
		}
		if enabled, err = s.importerOn(ctx, tx, tid); err != nil || !enabled {
			return err
		}
		job, found, err = getJob(ctx, tx, jobID)
		return err
	}); err != nil {
		return err
	}
	switch {
	case !enabled:
		return ErrImporterDisabled
	case !found:
		return ErrNoSuchJob
	case job.State != "quarantined" && job.State != "running":
		return ErrJobNotActive
	}
	plain, err := s.OpenQuarantine(ctx, t, jobID, ciphertext)
	if err != nil {
		return err
	}
	defer plain.Close()

	err = s.Parser.Run(runCtx, jobID, wire.Job{Kind: job.Kind, Secrets: SecretColumns(), Columns: columns}, plain, func(r wire.Record) error { return emit(itemOf(r)) })
	var now jobRow
	if serr := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		var err error
		now, _, err = getJob(ctx, tx, jobID)
		return err
	}); serr != nil {
		err = errors.Join(err, serr) // a job whose state cannot be read gives no result
	} else if now.State != "quarantined" && now.State != "running" {
		return ErrJobNotActive
	}
	var breach *parserhost.Breach
	if !errors.As(err, &breach) {
		return err
	}
	// The end of the job does not depend on the caller still waiting.
	end := context.WithValue(context.WithoutCancel(ctx), parserAbortKey{}, parserAbort{breach.Limit, breach.Code, breach.Where.String()})
	if aerr := s.runAbort(end, t, actor, jobID, breach.Limit); aerr != nil {
		return errors.Join(err, fmt.Errorf("migration: abort the job: %w", aerr))
	}
	return errors.Join(err, s.deleteBlob(end, t, jobID))
}

// runKey names one parse running in this process.
type runKey struct {
	t     tenant.ID
	jobID string
}

// cancelParse stops the parse of a job that has just ended, if this process is running one.
func (s *Service) cancelParse(t tenant.ID, jobID string) {
	if c, ok := s.running.Load(runKey{t, jobID}); ok {
		c.(context.CancelFunc)()
	}
}

// itemOf is the importer's view of one validated record.
func itemOf(r wire.Record) Item {
	it := Item{
		Ref: r.Ref, Kind: r.Kind, Name: r.Name, Declared: Class(r.Declared), Script: r.Script,
		Credential: r.Credential, RawSQL: r.RawSQL, OpenRequest: r.OpenRequest, Config: r.Config,
	}
	for _, d := range r.Diff {
		it.Diff = append(it.Diff, DiffEntry(d))
	}
	for _, g := range r.Grants {
		it.Grants = append(it.Grants, Grant(g))
	}
	return it
}
