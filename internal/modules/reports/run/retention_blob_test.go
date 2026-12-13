package run

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/skenzeriq/activediq/internal/platform/blob"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

func countFiles(t *testing.T, dir string) int {
	t.Helper()
	n := 0
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			n++
		}
		return nil
	})
	return n
}

// An expired export's file leaves the blob dir on the sweep; a fresh one is untouched (T-1083).
func TestSweepBlobsRemovesExpiredKeepsFresh(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)
	clock := now
	fs, err := blob.NewFS(dir, blob.WithClock(func() time.Time { return clock }))
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	tid := tenant.New()
	ctx := context.Background()
	put := func(key string, exp time.Time) {
		if _, err := fs.Put(ctx, tid, key, bytes.NewReader([]byte("x")), blob.PutOptions{ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	put("exports/old.csv", now.Add(time.Hour))
	put("exports/fresh.csv", now.Add(48*time.Hour))
	if countFiles(t, dir) != 2 {
		t.Fatalf("want 2 files, got %d", countFiles(t, dir))
	}
	clock = now.Add(2 * time.Hour) // old has expired
	s := &Service{Blobs: fs}
	if err := s.sweepBlobs(ctx); err != nil {
		t.Fatal(err)
	}
	if got := countFiles(t, dir); got != 1 {
		t.Fatalf("want 1 file on disk after sweep, got %d", got)
	}
	if _, _, err := fs.Get(ctx, tid, "exports/old.csv"); !errors.Is(err, blob.ErrNotFound) {
		t.Fatalf("old: %v", err)
	}
	r, _, err := fs.Get(ctx, tid, "exports/fresh.csv")
	if err != nil {
		t.Fatalf("fresh: %v", err)
	}
	r.Close()
}

type failSweeper struct{}

func (failSweeper) Sweep(context.Context) (blob.SweepResult, error) {
	return blob.SweepResult{}, errors.New("disk")
}

func (failSweeper) Delete(context.Context, tenant.ID, string) error { return errors.New("disk") }

func TestSweepBlobsNilAndFailure(t *testing.T) {
	if err := (&Service{}).sweepBlobs(context.Background()); err != nil {
		t.Fatal(err)
	}
	err := (&Service{Blobs: failSweeper{}}).sweepBlobs(context.Background())
	if err == nil || !strings.Contains(err.Error(), "blob sweep") {
		t.Fatalf("got %v", err)
	}
}
