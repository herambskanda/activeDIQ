package rights

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/ownerfile"
)

// stateDir returns a connector state directory under a parent that passes the parent trust check
// whatever the umask of the test run (t.TempDir subdirectories are group-writable under umask 002).
func stateDir(t *testing.T) string {
	t.Helper()
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o700); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(parent, "state")
	d, err := ownerfile.CreateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = d.Close()
	return dir
}

func TestFileBaselineStoreSaveThenLoadRoundTrip(t *testing.T) {
	dir := stateDir(t)
	s := FileBaselineStore{dir, "baseline.json"}
	if err := s.Save(&Baseline{VerificationID: "v1"}); err != nil {
		t.Fatal(err)
	}
	b, err := s.Load()
	if err != nil || b.VerificationID != "v1" {
		t.Fatalf("load: %v %+v", err, b)
	}
}

// Acceptance 2 (T-0537): a baseline another principal could read or write is refused with a typed error.
func TestFileBaselineStoreLoadRefusesWiderAccess(t *testing.T) {
	dir := stateDir(t)
	p := filepath.Join(dir, "baseline.json")
	s := FileBaselineStore{dir, "baseline.json"}
	if err := s.Save(&Baseline{VerificationID: "v1"}); err != nil {
		t.Fatal(err)
	}
	widenForTest(t, p)
	if _, err := s.Load(); !errors.Is(err, ErrBaselineUnsafe) {
		t.Fatalf("want ErrBaselineUnsafe, got %v", err)
	}
}

// A widened baseline is reported as tier0_baseline_missing with reason unsafe_acl, never adopted.
func TestEpochStateTreatsUnsafeBaselineAsMissing(t *testing.T) {
	d := stateDir(t)
	bp, rp := filepath.Join(d, "baseline.json"), filepath.Join(d, "records.log")
	s := FileBaselineStore{d, "baseline.json"}
	if err := s.Save(&Baseline{VerificationID: "v1", Entries: []ReportedEntry{{GUID: "00000000-0000-0000-0000-000000000001", Source: SourceRunInput}}}); err != nil {
		t.Fatal(err)
	}
	widenForTest(t, bp)
	ep := NewEpochState(s, FileRecordSink{d, "records.log"}, nil)
	if n, err := ep.Complete(context.Background(), "v2", nil); err != nil || n != 0 {
		t.Fatalf("complete: %d %v", n, err)
	}
	raw, err := os.ReadFile(rp)
	if err != nil || !strings.Contains(string(raw), `"reason":"unsafe_acl"`) {
		t.Fatalf("record: %v %q", err, raw)
	}
	if _, err := s.Load(); err != nil { // the replacement is created restricted again
		t.Fatalf("replacement baseline: %v", err)
	}
}

// Path names the file for tests that look at it from outside the store.
func (s FileBaselineStore) Path() string { return filepath.Join(s.Dir, s.Name) }

// Path names the file for tests that look at it from outside the sink.
func (s FileRecordSink) Path() string { return filepath.Join(s.Dir, s.Name) }

// T-0845: a baseline path that is a link to a baseline the service itself wrote (restricted, owned by
// the service identity) passes every owner and access check on its TARGET. Only the no-follow open
// (O_NOFOLLOW / FILE_FLAG_OPEN_REPARSE_POINT) refuses it. Adopting it would roll the Tier-0 baseline
// back to a stale copy. Removing the flag from ownerfile's readFile makes this test fail.
func TestFileBaselineStoreLoadRefusesLinkToOwnBaseline(t *testing.T) {
	d := stateDir(t)
	stale := FileBaselineStore{d, "stale.json"}
	if err := stale.Save(&Baseline{VerificationID: "STALE"}); err != nil {
		t.Fatal(err)
	}
	if b, err := stale.Load(); err != nil || b.VerificationID != "STALE" { // the target alone is acceptable
		t.Fatalf("target must load on its own: %+v, %v", b, err)
	}
	link := FileBaselineStore{d, "baseline.json"}
	if err := os.Symlink(stale.Path(), link.Path()); err != nil {
		t.Skipf("symlink unavailable (Windows needs Developer Mode or SeCreateSymbolicLinkPrivilege): %v", err)
	}
	b, err := link.Load()
	if !errors.Is(err, ErrBaselineUnsafe) || b != nil {
		t.Fatalf("link to own baseline: got %+v, %v; want ErrBaselineUnsafe and no baseline", b, err)
	}
}
