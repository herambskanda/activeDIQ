//go:build unix

package ownerfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

func readFile(path string) ([]byte, error) {
	// The parent is checked on its own handle and the file is opened relative to it (T-1218), so a
	// link another principal could add and remove cannot be the file we check. No group/other
	// access on the parent means no such principal exists.
	dir, base, err := splitPath(path)
	if err != nil {
		return nil, err
	}
	dirfd, err := openDirChecked(dir)
	if err != nil {
		if errors.Is(err, ErrDirUnsafe) {
			return nil, fmt.Errorf("%w: %w", ErrUnsafe, err)
		}
		return nil, err
	}
	defer unix.Close(dirfd)
	// O_NOFOLLOW: a symlink at the path is refused (ELOOP), never followed. O_NONBLOCK: open(2) on a
	// planted FIFO must not block before the regular-file check below.
	f, err := openAt(dirfd, base, path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, refuse(path, ErrNotRegular)
		}
		return nil, err
	}
	defer f.Close()
	return readOpened(f, path)
}

// readOpened verifies the open descriptor (fstat, never the path) and reads from it. name is only used
// for the base name in a refusal.
func readOpened(f *os.File, name string) ([]byte, error) {
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !st.Mode().IsRegular():
		return nil, refuse(name, ErrNotRegular)
	case !ownedBy(st, os.Geteuid()):
		return nil, refuse(name, ErrForeignOwner)
	case linkCount(st) > 1: // a hard link to some other file: not a baseline we created
		return nil, refuse(name, ErrNotRegular)
	case st.Mode().Perm()&0o077 != 0:
		return nil, refuse(name, nil)
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxReadSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxReadSize {
		return nil, refuse(name, nil)
	}
	return b, nil
}

// refuse wraps ErrUnsafe (and why, if given) with the base name only: never the full path.
func refuse(path string, why error) error {
	if why == nil {
		return fmt.Errorf("%w: %s", ErrUnsafe, filepath.Base(path))
	}
	return fmt.Errorf("%w: %w: %s", ErrUnsafe, why, filepath.Base(path))
}

func ensureDir(path string) error {
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return checkDir(path)
}

func checkDir(path string) error {
	// O_DIRECTORY|O_NOFOLLOW: a symlinked state directory is refused; fstat is on the open handle.
	fd, err := openDirChecked(path)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}
