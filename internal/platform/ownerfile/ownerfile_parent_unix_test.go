//go:build unix

package ownerfile

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

// widenDir makes a directory that other principals could add entries to.
func widenDir(t *testing.T, mode os.FileMode) string {
	t.Helper()
	d := t.TempDir()
	if err := os.Chmod(d, mode); err != nil {
		t.Fatal(err)
	}
	return d
}

// T-1218 AC1: a parent that is not owner-only is refused before any file is opened or created.
func TestParentDirNotOwnerOnlyRefusedNoFileOpened(t *testing.T) {
	for _, mode := range []os.FileMode{0o755, 0o750, 0o770, 0o707, 0o777, 0o701} {
		d := widenDir(t, mode)
		p := filepath.Join(d, "b.jsonl")

		if f, _, err := OpenAppend(p); !errors.Is(err, ErrDirUnsafe) || f != nil {
			t.Fatalf("OpenAppend in %v: f=%v err=%v", mode, f, err)
		}
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("OpenAppend created a file in a %v directory: %v", mode, err)
		}

		// An existing, perfectly good 0600 file is not opened either.
		if err := os.WriteFile(p, []byte("keep\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if f, _, err := OpenAppend(p); !errors.Is(err, ErrDirUnsafe) || f != nil {
			t.Fatalf("OpenAppend existing in %v: f=%v err=%v", mode, f, err)
		}
		b, err := ReadFile(p)
		if !errors.Is(err, ErrDirUnsafe) || !errors.Is(err, ErrUnsafe) || len(b) != 0 {
			t.Fatalf("ReadFile in %v: %q %v", mode, b, err)
		}
		if got, _ := os.ReadFile(p); string(got) != "keep\n" {
			t.Fatalf("content changed: %q", got)
		}
	}
}

// A symlinked parent is refused as well: O_NOFOLLOW on the directory open.
func TestParentDirSymlinkRefused(t *testing.T) {
	real := privDir(t)
	link := filepath.Join(privDir(t), "state")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(link, "b.jsonl")
	if _, _, err := OpenAppend(p); !errors.Is(err, ErrDirUnsafe) {
		t.Fatalf("OpenAppend: %v", err)
	}
	if _, err := ReadFile(p); !errors.Is(err, ErrDirUnsafe) {
		t.Fatalf("ReadFile: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(real, "b.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file created through the link: %v", err)
	}
}

// A missing parent is a plain not-exist error (ReadFile callers treat a missing baseline as such).
func TestMissingParentIsNotExist(t *testing.T) {
	p := filepath.Join(privDir(t), "gone", "b.jsonl")
	if _, _, err := OpenAppend(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenAppend: %v", err)
	}
	if _, err := ReadFile(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadFile: %v", err)
	}
}

func TestPathMustNameAFile(t *testing.T) {
	d := privDir(t)
	for _, p := range []string{d, d + "/", d + "/.", d + "/..", "/", "", "."} {
		if f, _, err := OpenAppend(p); err == nil {
			_ = f.Close()
			t.Fatalf("OpenAppend(%q) succeeded", p)
		}
		if _, err := ReadFile(p); err == nil {
			t.Fatalf("ReadFile(%q) succeeded", p)
		}
	}
}

// T-1218 AC2: after the parent is checked on its handle, the parent path is renamed and replaced by
// an attacker directory. The file must be opened in the directory that was checked, never looked up
// through the path again.
func TestOpenAppendUsesCheckedDirectoryAfterRename(t *testing.T) {
	root := privDir(t)
	state := filepath.Join(root, "state")
	moved := filepath.Join(root, "moved")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "b.jsonl"), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterDirCheckHook = func() {
		if err := os.Rename(state, moved); err != nil {
			t.Error(err)
			return
		}
		// The replacement a path lookup would find: attacker content at the same base name.
		if err := os.Mkdir(state, 0o700); err != nil {
			t.Error(err)
			return
		}
		if err := os.WriteFile(filepath.Join(state, "b.jsonl"), []byte("forged\n"), 0o666); err != nil {
			t.Error(err)
			return
		}
		if err := os.Chmod(filepath.Join(state, "b.jsonl"), 0o666); err != nil {
			t.Error(err)
		}
	}
	defer func() { afterDirCheckHook = nil }()

	f, _, err := OpenAppend(filepath.Join(state, "b.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	afterDirCheckHook = nil
	if _, err := f.WriteString("new\n"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(moved, "b.jsonl")); string(b) != "old\nnew\n" {
		t.Fatalf("checked directory: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(state, "b.jsonl")); string(b) != "forged\n" {
		t.Fatalf("replacement directory was written: %q", b)
	}
	if st, _ := os.Stat(filepath.Join(state, "b.jsonl")); st.Mode().Perm() != 0o666 {
		t.Fatalf("replacement file was chmodded: %v", st.Mode())
	}
}

// Same for creation: a file that does not exist yet is created in the checked directory.
func TestOpenAppendCreatesInCheckedDirectoryAfterRename(t *testing.T) {
	root := privDir(t)
	state := filepath.Join(root, "state")
	moved := filepath.Join(root, "moved")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	afterDirCheckHook = func() {
		if err := os.Rename(state, moved); err != nil {
			t.Error(err)
			return
		}
		if err := os.Mkdir(state, 0o700); err != nil {
			t.Error(err)
		}
	}
	defer func() { afterDirCheckHook = nil }()
	f, _, err := OpenAppend(filepath.Join(state, "b.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := os.Lstat(filepath.Join(moved, "b.jsonl")); err != nil {
		t.Fatalf("not created in the checked directory: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(state, "b.jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created in the replacement directory: %v", err)
	}
}

func TestReadFileUsesCheckedDirectoryAfterRename(t *testing.T) {
	root := privDir(t)
	state := filepath.Join(root, "state")
	moved := filepath.Join(root, "moved")
	if err := os.Mkdir(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "b.json"), []byte("genuine"), 0o600); err != nil {
		t.Fatal(err)
	}
	afterDirCheckHook = func() {
		if err := os.Rename(state, moved); err != nil {
			t.Error(err)
			return
		}
		if err := os.Mkdir(state, 0o700); err != nil {
			t.Error(err)
			return
		}
		if err := os.WriteFile(filepath.Join(state, "b.json"), []byte("FORGED"), 0o600); err != nil {
			t.Error(err)
		}
	}
	defer func() { afterDirCheckHook = nil }()
	b, err := ReadFile(filepath.Join(state, "b.json"))
	if err != nil || string(b) != "genuine" {
		t.Fatalf("got %q, %v", b, err)
	}
}

// T-1218 AC3: the T-0331 review harness. One goroutine links a sibling file in at the path and
// unlinks it again as fast as it can while OpenAppend runs 20k times. The attacker is a principal
// that can add entries to the parent, which is exactly what the parent check excludes: a directory
// open to group or other is refused, so nothing is opened and not a byte or a mode change can land
// in the sibling. (A same-euid or root attacker is outside the model and is not simulated; see the
// package comment in ownerfile_dir_unix.go.)
func TestLinkUnlinkLoopNeverReachesSibling(t *testing.T) {
	d := widenDir(t, 0o770) // the attacker's capability: group-writable parent
	sibling := filepath.Join(d, "ratchet")
	path := filepath.Join(d, "b.jsonl")
	if err := os.WriteFile(sibling, []byte("ratchet\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if os.Link(sibling, path) == nil {
				_ = os.Remove(path)
			}
		}
	}()

	for i := 0; i < 20000; i++ {
		f, _, err := OpenAppend(path)
		if err == nil {
			_, _ = f.WriteString("X")
			_ = f.Close()
			t.Fatalf("iteration %d: OpenAppend succeeded in an attacker-writable directory", i)
		}
		if !errors.Is(err, ErrDirUnsafe) {
			t.Fatalf("iteration %d: %v", i, err)
		}
	}
	stop.Store(true)
	wg.Wait()

	if b, _ := os.ReadFile(sibling); string(b) != "ratchet\n" {
		t.Fatalf("sibling content changed: %q", b)
	}
	if st, _ := os.Stat(sibling); st.Mode().Perm() != 0o600 {
		t.Fatalf("sibling mode changed: %v", st.Mode())
	}
}

// The owner-only parent is still usable, and the link-count refusal stays as defence in depth.
func TestOwnerOnlyParentStillOpens(t *testing.T) {
	d := privDir(t)
	f, _, err := OpenAppend(filepath.Join(d, "b.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

// T-1218 AC1 (security-architect review): a 0700 parent owned by someone other than the euid is
// refused. Runs without root: the effective uid the check compares against is shifted instead of
// the directory being chowned. Deleting the owner comparison in openDirChecked fails this test.
func TestParentDirForeignOwnerRefusedNoFileOpened(t *testing.T) {
	d := privDir(t)
	p := filepath.Join(d, "b.jsonl")
	if err := os.WriteFile(p, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(d, "new.jsonl")

	// Sanity: the same directory is accepted as the real owner.
	if f, _, err := OpenAppend(p); err != nil {
		t.Fatalf("owner-only parent refused as its owner: %v", err)
	} else {
		_ = f.Close()
	}

	orig := geteuid
	geteuid = func() int { return os.Geteuid() + 1 }
	defer func() { geteuid = orig }()

	if f, _, err := OpenAppend(p); !errors.Is(err, ErrDirUnsafe) || f != nil {
		t.Fatalf("OpenAppend existing: f=%v err=%v", f, err)
	}
	if f, _, err := OpenAppend(missing); !errors.Is(err, ErrDirUnsafe) || f != nil {
		t.Fatalf("OpenAppend new: f=%v err=%v", f, err)
	}
	if _, err := os.Lstat(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("OpenAppend created a file in a foreign-owned directory: %v", err)
	}
	if err := CheckDir(d); !errors.Is(err, ErrDirUnsafe) {
		t.Fatalf("CheckDir: got %v, want ErrDirUnsafe", err)
	}
	b, err := ReadFile(p)
	if !errors.Is(err, ErrDirUnsafe) || !errors.Is(err, ErrUnsafe) || len(b) != 0 {
		t.Fatalf("ReadFile: %q %v", b, err)
	}
	if got, _ := os.ReadFile(p); string(got) != "keep\n" {
		t.Fatalf("content changed: %q", got)
	}
}
