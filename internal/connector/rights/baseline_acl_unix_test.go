//go:build unix

package rights

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/skenzeriq/activediq/internal/platform/ownerfile"
)

func widenForTest(t *testing.T, p string) {
	t.Helper()
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
}

// T-0577 AC2 (Unix): a baseline path that is a symlink to a foreign file is refused by Load and the
// foreign contents are never returned.
func TestFileBaselineStoreLoadRefusesSymlinkSwap(t *testing.T) {
	d := stateDir(t)
	s := FileBaselineStore{d, "baseline.json"}
	if err := s.Save(&Baseline{VerificationID: "v1"}); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(d, "foreign")
	if err := os.WriteFile(foreign, []byte(`{"verification_id":"FORGED","entries":[]}`), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(foreign, 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(d, s.Name)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(foreign, filepath.Join(d, s.Name)); err != nil {
		t.Fatal(err)
	}
	b, err := s.Load()
	if !errors.Is(err, ErrBaselineUnsafe) || b != nil {
		t.Fatalf("got %+v, %v", b, err)
	}
}

// T-1339 AC1 (Unix): a state directory whose parent another principal can write to (or that is a
// link) is refused by Load, Save and the sink, and nothing is written.
func TestFileStoresRefuseUntrustedParent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(t *testing.T, parent string) string // returns the state dir to use
	}{
		{"writable by group/others", func(t *testing.T, parent string) string {
			if err := os.Chmod(parent, 0o777); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(parent, "state")
		}},
		{"parent is a symlink", func(t *testing.T, parent string) string {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(parent, link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "state")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := stateDir(t)
			parent := filepath.Dir(dir)
			use := tc.break_(t, parent)
			if err := (FileBaselineStore{use, "baseline.json"}).Save(&Baseline{VerificationID: "v1"}); !errors.Is(err, ownerfile.ErrParentUnsafe) {
				t.Fatalf("Save: got %v", err)
			}
			if _, err := (FileBaselineStore{use, "baseline.json"}).Load(); !errors.Is(err, ErrBaselineUnsafe) {
				t.Fatalf("Load: got %v", err)
			}
			if err := (FileRecordSink{use, "records.log"}).WriteShrink(t.Context(), ShrinkRecord{Event: "tier0_set_shrink"}); !errors.Is(err, ErrBaselineUnsafe) {
				t.Fatalf("sink: got %v", err)
			}
			ents, _ := os.ReadDir(dir)
			if len(ents) != 0 {
				t.Fatalf("something was written: %v", ents)
			}
		})
	}
}

// A records file another principal could have written is refused, not corrected in place.
func TestFileRecordSinkRefusesWiderFile(t *testing.T) {
	d := stateDir(t)
	sink := FileRecordSink{d, "records.log"}
	if err := sink.WriteShrink(t.Context(), ShrinkRecord{Event: "tier0_set_shrink"}); err != nil {
		t.Fatal(err)
	}
	widenForTest(t, filepath.Join(d, "records.log"))
	if err := sink.WriteShrink(t.Context(), ShrinkRecord{Event: "tier0_set_shrink"}); !errors.Is(err, ErrBaselineUnsafe) {
		t.Fatalf("got %v", err)
	}
}
