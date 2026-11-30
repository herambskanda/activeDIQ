//go:build !windows

package ownerfile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSymlinkAndNonRegularRefused(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "target")
	if err := os.WriteFile(target, []byte("t"), 0o666); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenAppend(link); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("symlink: %v", err)
	}
	if st, _ := os.Stat(target); st.Mode().Perm() == 0o600 {
		t.Fatalf("target was chmodded: %v", st.Mode())
	}
	if _, _, err := OpenAppend(d); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("dir: %v", err)
	}
}

func TestOwnedBy(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Lstat(p)
	if !ownedBy(st, os.Geteuid()) {
		t.Fatal("own file must be accepted")
	}
	if ownedBy(st, os.Geteuid()+1) {
		t.Fatal("file of another uid must be refused")
	}
}

func TestCreateTempIsOwnerOnlyBeforeWrite(t *testing.T) {
	f, err := CreateTemp(t.TempDir(), ".baseline-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if st, _ := f.Stat(); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
}

// T-0845 AC3: a path that is a symlink to the service's OWN 0600 file is refused, and the target is
// neither opened for append nor changed.
func TestOpenAppendRefusesSymlinkToOwnFile(t *testing.T) {
	d := t.TempDir()
	own := filepath.Join(d, "own")
	if err := os.WriteFile(own, []byte("OWN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "records.log")
	if err := os.Symlink(own, link); err != nil {
		t.Fatal(err)
	}
	f, _, err := OpenAppend(link)
	if !errors.Is(err, ErrNotRegular) || f != nil {
		if f != nil {
			f.Close()
		}
		t.Fatalf("got %v, want ErrNotRegular and no file", err)
	}
	if b, _ := os.ReadFile(own); string(b) != "OWN\n" {
		t.Fatalf("target changed: %q", b)
	}
}

// T-0331 AC2: a baseline with a second hard link is refused and not chmodded.
func TestHardLinkedBaselineRefused(t *testing.T) {
	d := t.TempDir()
	other := filepath.Join(d, "other")
	if err := os.WriteFile(other, []byte("o"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(other, 0o644); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(d, "b.jsonl")
	if err := os.Link(other, p); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if _, _, err := OpenAppend(p); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("want ErrNotRegular, got %v", err)
	}
	if st, _ := os.Stat(other); st.Mode().Perm() != 0o644 {
		t.Fatalf("the other name was chmodded: %v", st.Mode())
	}
	if _, err := ReadFile(p); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("ReadFile: want ErrNotRegular, got %v", err)
	}
}

// T-0331 AC1: after the single open, nothing touches the path. The path is swapped for a symlink to a
// victim after the open and before the checks; the correction must land on the opened file, and the
// victim must be left alone.
func TestSwapAfterOpenCorrectsOpenedFileNotPath(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "b.jsonl")
	if err := os.WriteFile(p, []byte("old\n"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(d, "victim")
	if err := os.WriteFile(victim, []byte("v"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(victim, 0o644); err != nil {
		t.Fatal(err)
	}
	moved := filepath.Join(d, "moved")
	afterOpenHook = func() {
		if err := os.Rename(p, moved); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(victim, p); err != nil {
			t.Error(err)
		}
	}
	defer func() { afterOpenHook = nil }()
	f, corrected, err := OpenAppend(p)
	if err != nil || !corrected {
		t.Fatal(corrected, err)
	}
	defer f.Close()
	if _, err := f.WriteString("new\n"); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(victim); st.Mode().Perm() != 0o644 {
		t.Fatalf("victim chmodded: %v", st.Mode())
	}
	if st, _ := os.Stat(moved); st.Mode().Perm() != 0o600 {
		t.Fatalf("opened file not corrected: %v", st.Mode())
	}
	if b, _ := os.ReadFile(victim); string(b) != "v" {
		t.Fatalf("victim written: %q", b)
	}
	if b, _ := os.ReadFile(moved); string(b) != "old\nnew\n" {
		t.Fatalf("content %q", b)
	}
}

// A dangling symlink at the path must not be followed to create its target.
func TestDanglingSymlinkNotFollowedOnCreate(t *testing.T) {
	d := t.TempDir()
	target := filepath.Join(d, "target")
	p := filepath.Join(d, "b.jsonl")
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenAppend(p); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("want ErrNotRegular, got %v", err)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("target was created through the link")
	}
}

// A FIFO at the path neither blocks the open nor is accepted.
func TestFIFORefusedWithoutBlocking(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.jsonl")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() { _, _, err := OpenAppend(p); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("want ErrNotRegular, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("OpenAppend blocked on a FIFO")
	}
}

// Our own file with the owner write bit removed is narrower than 0600: still corrected, as before.
func TestOwnerReadOnlyFileCorrected(t *testing.T) {
	p := filepath.Join(t.TempDir(), "b.jsonl")
	if err := os.WriteFile(p, []byte("old\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() == 0 {
		t.Skip("root bypasses the mode check")
	}
	f, corrected, err := OpenAppend(p)
	if err != nil || !corrected {
		t.Fatal(corrected, err)
	}
	_ = f.Close()
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
}
