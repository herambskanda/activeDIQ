package export_test

import (
	"context"
	"io/fs"
	"path/filepath"
	"testing"

	"github.com/skenzeriq/activediq/internal/modules/reports/export"
	"github.com/skenzeriq/activediq/internal/platform/store/storetest"
)

// An export record expired ahead of its file's own expiry (migration 0129) loses the file at the next
// retention pass; the other export keeps its file.
func Test_retention_deletes_the_files_of_expired_exports(t *testing.T) {
	storetest.EachVersion(t, func(t *testing.T, s *storetest.Server) {
		e := setup(t, s)
		e.runs.Blobs = e.exp.Blob
		r := e.finishedRun(alice)
		gone, kept := e.export(alice, r.ID, export.CSV), e.export(alice, r.ID, export.CSV)
		files := func() (n int) {
			t.Helper()
			if err := filepath.WalkDir(e.blobDir, func(_ string, d fs.DirEntry, err error) error {
				if err == nil && d.Type().IsRegular() {
					n++
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := files()
		if err := e.exec(`UPDATE public.report_exports SET state = 'expired' WHERE id = $1::uuid`, gone.ID.String()); err != nil {
			t.Fatal(err)
		}
		if _, err := e.runs.Retention(context.Background(), e.tid, *e.clock); err != nil {
			t.Fatal(err)
		}
		// each stored file has one regular file or more beside its metadata; half of them go
		if after := files(); after != before/2 {
			t.Errorf("files on disk: %d before, %d after, want %d", before, after, before/2)
		}
		if _, _, err := e.download(alice, kept.ID); err != nil {
			t.Errorf("the other export lost its file: %v", err)
		}
	})
}
