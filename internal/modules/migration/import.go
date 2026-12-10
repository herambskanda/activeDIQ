package migration

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/skenzeriq/activediq/internal/migrationparser/wire"
	"github.com/skenzeriq/activediq/internal/platform/authority"
	"github.com/skenzeriq/activediq/internal/platform/blob"
	"github.com/skenzeriq/activediq/internal/platform/operation"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// QuarantineFiles stores quarantine objects and reads them back.
type QuarantineFiles interface {
	QuarantineSink
	Open(ctx context.Context, tenantID tenant.ID, jobID string) (io.ReadCloser, error)
}

// ErrNotUserCSV: the file's header names fewer than two known columns. Nothing of it is recorded: a file
// without a header row would otherwise put the cell values of its first row into the report.
var ErrNotUserCSV = errors.New("migration: the header row is not a recognised ADManager Plus CSV header")

// minKnownColumns is how many recognised columns make a row a header.
const minKnownColumns = 2

// unknownBuild is recorded as the ADMP build: a CSV does not name the build that wrote it.
const unknownBuild = "unknown"

// Begin implements QuarantineSink over the blob store: the writes are piped into one Put.
func (q quarantine) Begin(ctx context.Context, tenantID, jobID string) (QuarantineWriter, error) {
	t, err := tenant.Parse(tenantID)
	if err != nil {
		return nil, err
	}
	pr, pw := io.Pipe()
	w := &blobWriter{pw: pw, done: make(chan struct{}), del: func() error {
		return q.blobs.Delete(context.WithoutCancel(ctx), t, quarantineKey(jobID))
	}}
	go func() {
		defer close(w.done)
		_, w.err = q.blobs.Put(ctx, t, quarantineKey(jobID), pr, blob.PutOptions{})
		_ = pr.CloseWithError(w.err) // a Put that stopped early unblocks the writer
	}()
	return w, nil
}

// Open implements QuarantineFiles.
func (q quarantine) Open(ctx context.Context, t tenant.ID, jobID string) (io.ReadCloser, error) {
	r, _, err := q.blobs.Get(ctx, t, quarantineKey(jobID))
	return r, err
}

type blobWriter struct {
	pw   *io.PipeWriter
	done chan struct{}
	err  error // of Put; read only after done
	del  func() error
}

func (w *blobWriter) Write(p []byte) (int, error) { return w.pw.Write(p) }

func (w *blobWriter) Commit() error {
	_ = w.pw.Close()
	<-w.done
	return w.err
}

func (w *blobWriter) Abort() error {
	_ = w.pw.CloseWithError(errors.New("migration: upload aborted"))
	<-w.done
	if w.err != nil {
		return nil //nolint:nilerr // Put failed, so there is no object to delete
	}
	return w.del()
}

// ImportResult is the recorded column report of one uploaded file.
type ImportResult struct {
	JobID   string
	Outcome FidelityOutcome
}

// ImportCSV takes one CSV upload to a column report: it makes a project, quarantines the file, has the
// parser process read its header, records one fidelity item per column, and ends the job, which destroys
// the key and deletes the file. No cell value of a data row is returned by the parser or stored.
func (s *Service) ImportCSV(ctx context.Context, t tenant.ID, actor authority.Chain, body io.Reader) (res ImportResult, err error) {
	if _, ok := s.swept.Load(t); !ok || s.Files == nil {
		return res, ErrImporterDisabled // no TTL sweep for this tenant: an abandoned upload would never expire
	}
	// The switch is asked before the project is made, so a disabled tenant leaves nothing behind.
	var enabled bool
	if err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		tid, err := tenantIDOf(ctx, tx)
		if err != nil {
			return err
		}
		enabled, err = s.importerOn(ctx, tx, tid)
		return err
	}); err != nil {
		return res, err
	}
	if !enabled {
		return res, ErrImporterDisabled
	}
	project, err := s.CreateProject(ctx, t, actor, "ADManager Plus CSV import")
	if err != nil {
		return res, err
	}
	up, err := s.Upload(ctx, t, actor, s.Files, UploadInput{
		ProjectID: project, SourceKind: SourceCSV, ADMPBuild: unknownBuild, DeclaredSize: -1, Body: body,
	})
	if err != nil {
		return res, err
	}
	res.JobID = up.Job.ID
	// The job ends here whatever happens next, even if the caller has gone: it frees the user's quota slot.
	defer func() {
		end := context.WithoutCancel(ctx)
		if aerr := s.AbortJob(end, t, actor, res.JobID); aerr != nil && !errors.Is(aerr, ErrJobNotActive) && err != nil {
			err = errors.Join(err, aerr)
		}
	}()
	file, err := s.Files.Open(ctx, t, res.JobID)
	if err != nil {
		return res, fmt.Errorf("migration: open quarantine: %w", err)
	}
	defer file.Close()
	var items []Item
	if err := s.parse(ctx, t, actor, res.JobID, true, file, func(it Item) error {
		if it.Kind != wire.KindColumn || len(items) >= MaxItemsPerRecord {
			return fmt.Errorf("%w: the parser returned something other than a column", ErrInvalid)
		}
		items = append(items, it)
		return nil
	}); err != nil {
		return res, err
	}
	if knownColumns(items) < minKnownColumns {
		return res, ErrNotUserCSV
	}
	res.Outcome, err = s.RecordFidelity(ctx, t, actor, RecordFidelityInput{JobID: res.JobID, Items: items})
	return res, err
}

// FidelityPage is one page of a job's report, with the counts of the whole job.
type FidelityPage struct {
	Rows    []FidelityRow
	ByClass map[string]int
	More    bool
}

var errPageFull = errors.New("page full")

// ListFidelity returns up to limit rows of a job after the item sequence number after (-1: from the
// start). Errors: ErrNoSuchJob, operation.ErrDenied.
func (s *Service) ListFidelity(ctx context.Context, t tenant.ID, actor authority.Chain, jobID string, after, limit int) (FidelityPage, error) {
	var p FidelityPage
	if !uuidRe.MatchString(jobID) {
		return p, fmt.Errorf("%w: job id malformed", ErrInvalid)
	}
	if s.Authz == nil {
		return p, fmt.Errorf("%w: no authoriser configured", operation.ErrDenied)
	}
	target := authority.TargetRef{GUID: jobID, Class: TargetClassJob}
	if err := s.Authz.Authorize(authority.WithTenant(ctx, t.String()), actor, PermImport, target, authority.Facts{Exists: true}); err != nil {
		return p, fmt.Errorf("%w: %w", operation.ErrDenied, err)
	}
	err := s.DB.WithTenant(ctx, t, func(ctx context.Context, tx store.Tx) error {
		_, found, err := jobState(ctx, tx, jobID)
		if err != nil {
			return err
		}
		if !found {
			return ErrNoSuchJob
		}
		if p.ByClass, _, err = counts(ctx, tx, jobID); err != nil {
			return err
		}
		err = listFidelity(ctx, tx, jobID, func(r FidelityRow) error {
			switch {
			case r.Seq <= after:
				return nil
			case len(p.Rows) == limit:
				p.More = true
				return errPageFull
			}
			p.Rows = append(p.Rows, r)
			return nil
		})
		if errors.Is(err, errPageFull) {
			return nil
		}
		return err
	})
	return p, err
}
