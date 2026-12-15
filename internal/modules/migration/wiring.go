package migration

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/skenzeriq/activediq/internal/modules/migration/parserhost"
	"github.com/skenzeriq/activediq/internal/platform/blob"
	"github.com/skenzeriq/activediq/internal/platform/module"
	"github.com/skenzeriq/activediq/internal/platform/module/jobcontrib"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// quarantine keeps the importer's objects in the platform blob store.
type quarantine struct{ blobs blob.Store }

func quarantineKey(jobID string) string { return "migration/quarantine/" + jobID }

// Delete implements QuarantineDeleter.
func (q quarantine) Delete(ctx context.Context, t tenant.ID, jobID string) error {
	return q.blobs.Delete(ctx, t, quarantineKey(jobID))
}

// parserMaxRecords is the most items one parse returns in the composed server, below the host's ceiling.
const parserMaxRecords = 100_000

// newParser is the host of the parser binary that ships next to the server binary. It starts nothing: on a
// host that cannot apply the sandbox, or without the binary, every parse is refused
// (knowledge/development/runbooks/importer-parser-sandbox.md).
func newParser() (*parserhost.Host, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("migration: locate the parser binary: %w", err)
	}
	return parserhost.New(parserhost.Config{
		Binary: filepath.Join(filepath.Dir(exe), parserhost.BinaryName()),
		Limits: parserhost.Limits{Records: parserMaxRecords},
	})
}

// build makes the importer's service from the kernel ports and refuses to start on a bad configuration.
// It returns nil, nil when there is no database or no blob store: no sweep is scheduled then, so the
// importer is off. On a host that does not admit the parser the service is built, so that its jobs are
// still swept, but the importer is off and the reason is logged.
func (m *Module) build() (*Service, error) {
	d := m.deps
	if d.DB == nil || d.BlobDir == "" {
		return nil, nil
	}
	if d.Jobs == nil || d.Audit == nil {
		return nil, errors.New("migration: the module needs the job registry and the audit trail")
	}
	blobs, err := blob.NewFS(d.BlobDir)
	if err != nil {
		return nil, fmt.Errorf("migration: blob store: %w", err)
	}
	parser, err := newParser()
	if err != nil {
		return nil, err
	}
	q := quarantine{blobs}
	s := &Service{DB: d.DB, Runner: d.Runner, Authz: d.Authz, Audit: d.Audit, Blobs: q, Files: q, Parser: parser}
	if d.Keys != nil { // a nil pointer in an interface would defeat the upload's nil check
		s.Keys = d.Keys
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	probe := func(ctx context.Context) error { return m.probe(ctx, parser) }
	if err := parserhost.Admit(context.Background(), m.goos, probe); err != nil {
		slog.Warn("migration: the importer is off on this host", "reason", err)
	} else {
		s.ParserAdmitted = true
	}
	return s, nil
}

// registerSweep contributes the TTL sweep, and only then marks the service as swept: the importer's gate.
func (m *Module) registerSweep(r *module.Registrar, s *Service) error {
	if err := r.Job(jobcontrib.Job{Kind: s.sweepKind(m.deps.Jobs), Seed: func(ctx context.Context, tx store.Tx, tid tenant.ID) error {
		if err := s.scheduleSweep(ctx, m.deps.Jobs, tx, tid); err != nil {
			return err
		}
		s.swept.Store(tid, true)
		return nil
	}}); err != nil {
		return err
	}
	s.SweepScheduled = true
	return nil
}
