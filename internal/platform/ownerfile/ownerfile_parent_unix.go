//go:build unix

package ownerfile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// The parent directory is the trust anchor for hard-link safety (T-1218).
//
// A link count read from a file handle is a point-in-time fact: a principal who can add and remove
// entries in the parent can link another euid-owned file at the path, let us open it (Nlink 2), then
// unlink the path name before our fstat (Nlink 1), and every append and fchmod would land in the
// other file. Nothing checked on the file handle can close that. What closes it is that nobody but
// the service identity (and root) can add or remove entries at all: the parent is opened once
// (O_DIRECTORY|O_NOFOLLOW), fstat'ed on that handle (owned by the euid, no group or other bits;
// on Linux a POSIX.1e ACL entry shows up in the group bits as the mask, but macOS extended ACLs and
// FreeBSD/NFSv4 ACLs do not, see connector-contract §8.3a), and the file is then opened with
// openat(2) relative to that handle, so the checked directory object is the one the entry is looked
// up in even if the path to it is renamed or replaced after the check.
//
// Residual, not closable in this package: a principal running as the same euid or as root. Both can
// rewrite the baseline directly, which is outside this threat model (connector-contract §8.3a).

// geteuid is the effective uid the parent directory must be owned by. A variable only so a test can
// prove the owner comparison is what refuses a foreign-owned 0700 directory without needing root.
var geteuid = os.Geteuid

// splitPath returns the directory and the final element of path. The final element must be a plain
// name: openat on "." or ".." would name the directory itself or its parent.
func splitPath(path string) (dir, base string, err error) {
	clean := filepath.Clean(path)
	// filepath.Dir drops the trailing separator: "link/" would resolve a final symlink, and the
	// parent must be opened with O_NOFOLLOW on its last element.
	dir, base = filepath.Dir(clean), filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return "", "", fmt.Errorf("ownerfile: %q does not name a file", filepath.Base(path))
	}
	return dir, base, nil
}

// openDirChecked opens dir without following a final symlink and checks it on the open handle: it
// is a directory, owned by the effective uid, with no access for group or other. On a failed check
// it returns an error wrapping ErrDirUnsafe and no descriptor. The caller closes the descriptor.
func openDirChecked(dir string) (int, error) {
	fd, err := retryEINTR(func() (int, error) {
		return unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	})
	if err != nil {
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
			return -1, fmt.Errorf("%w: %s", ErrDirUnsafe, filepath.Base(dir))
		}
		return -1, &fs.PathError{Op: "open", Path: dir, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return -1, &fs.PathError{Op: "fstat", Path: dir, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != geteuid() || st.Mode&0o077 != 0 {
		_ = unix.Close(fd)
		return -1, fmt.Errorf("%w: %s", ErrDirUnsafe, filepath.Base(dir))
	}
	if afterDirCheckHook != nil {
		afterDirCheckHook()
	}
	return fd, nil
}

// openAt opens base relative to the checked directory handle dirfd. path is only for error text.
func openAt(dirfd int, base, path string, flags int, perm uint32) (*os.File, error) {
	fd, err := retryEINTR(func() (int, error) {
		return unix.Openat(dirfd, base, flags|unix.O_CLOEXEC, perm)
	})
	if err != nil {
		return nil, &fs.PathError{Op: "openat", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func retryEINTR(op func() (int, error)) (int, error) {
	for {
		fd, err := op()
		if !errors.Is(err, syscall.EINTR) {
			return fd, err
		}
	}
}
