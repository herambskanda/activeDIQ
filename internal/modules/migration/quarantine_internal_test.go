package migration

import (
	"context"
	"io"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/blob"
	"github.com/skenzeriq/activediq/internal/platform/tenant"
)

// The blob store adapter: a committed object reads back whole; an aborted one, before or after Commit, is
// gone.
func TestQuarantineOverTheBlobStore(t *testing.T) {
	fs, err := blob.NewFS(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	tid, err := tenant.Parse("11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	q, ctx, id := quarantine{fs}, context.Background(), "22222222-2222-4222-8222-222222222222"
	write := func() QuarantineWriter {
		w, err := q.Begin(ctx, tid.String(), id)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("sealed bytes")); err != nil {
			t.Fatal(err)
		}
		return w
	}
	gone := func(when string) {
		if r, err := q.Open(ctx, tid, id); err == nil {
			r.Close()
			t.Errorf("%s: the object is still there", when)
		}
	}
	if err := write().Abort(); err != nil {
		t.Fatal(err)
	}
	gone("abort before commit")
	w := write()
	if err := w.Commit(); err != nil {
		t.Fatal(err)
	}
	r, err := q.Open(ctx, tid, id)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(r)
	r.Close()
	if err != nil || string(got) != "sealed bytes" {
		t.Fatalf("read %q, %v", got, err)
	}
	if err := w.Abort(); err != nil {
		t.Fatal(err)
	}
	gone("abort after commit")
}
