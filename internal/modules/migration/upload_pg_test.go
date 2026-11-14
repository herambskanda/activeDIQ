package migration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/migration"
	"github.com/skenzeriq/activediq/internal/platform/store"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// memSink is an in-memory quarantine that records what was kept and discarded.
type memSink struct {
	begun, committed, aborted int
	last                      *bytes.Buffer
	discard                   bool // do not keep the bytes (the cap test streams 256 MiB)
}

type memW struct {
	s *memSink
	b *bytes.Buffer
}

func (m *memSink) Begin(context.Context, string, string) (migration.QuarantineWriter, error) {
	m.begun++
	m.last = &bytes.Buffer{}
	return &memW{m, m.last}, nil
}
func (w *memW) Write(p []byte) (int, error) {
	if w.s.discard {
		return len(p), nil
	}
	return w.b.Write(p)
}
func (w *memW) Commit() error { w.s.committed++; return nil }
func (w *memW) Abort() error  { w.s.aborted++; return nil }

// endless yields zeros forever and counts what was read.
type endless struct{ n int64 }

func (e *endless) Read(p []byte) (int, error) { e.n += int64(len(p)); return len(p), nil }

func TestUpload(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		ctx := context.Background()
		const max = migration.MaxReportBytes

		t.Run("migration_upload_hard_cap_ignores_declared_size", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			sink := &memSink{discard: true}
			src := &endless{}
			// The client declares 1 KiB; the stream is endless.
			res, err := e.svc.Upload(ctx, e.tid, chain("ann"), sink, migration.UploadInput{
				ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "125.3.1", DeclaredSize: 1024, Body: src})
			if !errors.Is(err, migration.ErrSizeLimit) {
				t.Fatalf("err = %v", err)
			}
			if res.Job.State != "rejected" || res.Job.LimitHit != "upload_size_256mib" || len(res.Job.SourceSHA256) != 0 {
				t.Fatalf("job = %+v", res.Job)
			}
			if src.n > max+1<<20 || src.n < max+1 { // io.Copy reads in chunks, never more than the cap plus one buffer
				t.Fatalf("read %d bytes, cap %d", src.n, max)
			}
			if sink.aborted != 1 || sink.committed != 0 {
				t.Fatalf("sink = %+v", sink)
			}
		})

		t.Run("migration_upload_server_side_sha256_is_of_record", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			body := []byte("name,email\nann,ann@example.test\n")
			want := sha256.Sum256(body)
			sink := &memSink{}
			res, err := e.svc.Upload(ctx, e.tid, chain("ann"), sink, migration.UploadInput{
				ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "125.3.1", DeclaredSize: 1,
				DeclaredSHA256: hex.EncodeToString(make([]byte, 32)), Body: bytes.NewReader(body)})
			if err != nil {
				t.Fatal(err)
			}
			if res.SHA256Matched {
				t.Fatal("a wrong declared digest must be reported as not matched")
			}
			if res.Job.State != "quarantined" || !bytes.Equal(res.Job.SourceSHA256, want[:]) || res.Job.SizeBytes != int64(len(body)) {
				t.Fatalf("job = %+v", res.Job)
			}
			if sink.committed != 1 || sink.last.String() != string(body) {
				t.Fatalf("sink = %+v", sink)
			}
		})

		t.Run("migration_upload_matching_declared_sha", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			body := []byte("x")
			sum := sha256.Sum256(body)
			res, err := e.svc.Upload(ctx, e.tid, chain("ann"), &memSink{}, migration.UploadInput{
				ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: -1,
				DeclaredSHA256: hex.EncodeToString(sum[:]), Body: bytes.NewReader(body)})
			if err != nil || !res.SHA256Matched {
				t.Fatalf("res = %+v err = %v", res, err)
			}
		})

		t.Run("migration_upload_declared_over_limit_reads_nothing", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			sink := &memSink{}
			src := &endless{}
			_, err := e.svc.Upload(ctx, e.tid, chain("ann"), sink, migration.UploadInput{
				ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: max + 1, Body: src})
			if !errors.Is(err, migration.ErrSizeLimit) || src.n != 0 || sink.begun != 0 {
				t.Fatalf("err=%v read=%d sink=%+v", err, src.n, sink)
			}
		})

		t.Run("migration_upload_quota_refusal_discards_quarantine", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			sink := &memSink{}
			up := func() error {
				_, err := e.svc.Upload(ctx, e.tid, chain("ann"), sink, migration.UploadInput{
					ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: -1, Body: bytes.NewReader([]byte("a"))})
				return err
			}
			if err := up(); err != nil {
				t.Fatal(err)
			}
			if err := up(); !errors.Is(err, migration.ErrQuotaUser) {
				t.Fatalf("err = %v", err)
			}
			if sink.aborted != 1 {
				t.Fatalf("second object must be discarded: %+v", sink)
			}
		})

		t.Run("migration_rejected_bounded_per_tenant", func(t *testing.T) {
			e := setup(t, s)
			p := e.project(t)
			sink := &memSink{}
			over := func() error {
				_, err := e.svc.Upload(ctx, e.tid, chain("ann"), sink, migration.UploadInput{
					ProjectID: p, SourceKind: migration.SourceCSV, ADMPBuild: "1", DeclaredSize: max + 1, Body: io.LimitReader(&endless{}, 1)})
				return err
			}
			for i := 0; i < migration.MaxRejectedPerWindow; i++ {
				if err := over(); !errors.Is(err, migration.ErrSizeLimit) {
					t.Fatalf("#%d: %v", i, err)
				}
			}
			before := len(e.rec.evs)
			for i := 0; i < 5; i++ {
				if err := over(); !errors.Is(err, migration.ErrRejectedBudget) {
					t.Fatalf("over budget: %v", err)
				}
			}
			var got int
			err := e.db.WithTenant(ctx, e.tid, func(ctx context.Context, tx store.Tx) error {
				return tx.QueryRow(ctx, `SELECT count(*)::int FROM public.migration_jobs WHERE state='rejected'`).Scan(&got)
			})
			if err != nil {
				t.Fatal(err)
			}
			if got != migration.MaxRejectedPerWindow || len(e.rec.evs) != before {
				t.Fatalf("rejected rows=%d audit grew %d->%d", got, before, len(e.rec.evs))
			}
		})
	})
}
