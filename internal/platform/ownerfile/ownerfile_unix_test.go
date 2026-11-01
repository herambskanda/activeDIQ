//go:build !windows

package ownerfile

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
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

// T-0845 AC3: OpenAppend's final open is the defence against a symlink planted after ensure() ran
// (ensure's Lstat refuses a link that exists beforehand, so the case above cannot pin the flag).
// Reproduce that race by opening a link to the service's own file with exactly the flags OpenAppend
// uses: noFollow must make it fail with ELOOP rather than open the target.
func TestOpenAppendFinalOpenDoesNotFollowSymlink(t *testing.T) {
	if noFollow != syscall.O_NOFOLLOW || noFollow == 0 {
		t.Fatalf("noFollow = %#x, want O_NOFOLLOW", noFollow)
	}
	d := t.TempDir()
	own := filepath.Join(d, "own")
	if err := os.WriteFile(own, []byte("OWN\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(d, "records.log")
	if err := os.Symlink(own, link); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(link, os.O_APPEND|os.O_CREATE|os.O_WRONLY|noFollow, 0o600)
	if err == nil {
		f.Close()
		t.Fatal("open with noFollow followed the symlink")
	}
	if !errors.Is(err, syscall.ELOOP) {
		t.Fatalf("got %v, want ELOOP", err)
	}
}
