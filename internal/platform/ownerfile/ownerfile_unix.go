//go:build unix

package ownerfile

import (
	"errors"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// os.CreateTemp creates with 0600 and O_EXCL. The directory is the caller's: Save checks it with
// EnsureDir at startup and renames within it.
func createTemp(dir, pattern string) (*os.File, error) { return os.CreateTemp(dir, pattern) }

// openAttempts bounds the open/create loop: each lap is lost only to a concurrent create or delete.
const openAttempts = 8

// appendFlags: O_NOFOLLOW refuses a symlink at the path (ELOOP) instead of following it; O_NONBLOCK
// stops open(2) blocking on a planted FIFO (it fails with ENXIO) before the regular-file check.
const appendFlags = os.O_WRONLY | os.O_APPEND | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func openAppend(path string) (*os.File, bool, error) {
	// Check the parent once, on its handle, and open every entry relative to that handle (T-1218).
	dir, base, err := splitPath(path)
	if err != nil {
		return nil, false, err
	}
	dirfd, err := openDirChecked(dir)
	if err != nil {
		return nil, false, err
	}
	defer unix.Close(dirfd)
	repaired := false // set when the mode was repaired before the writable open could succeed
	for i := 0; i < openAttempts; i++ {
		f, created, fixed, err := openOrCreate(dirfd, base, path)
		repaired = repaired || fixed
		switch {
		case err == nil:
			if afterOpenHook != nil {
				afterOpenHook()
			}
			corrected, err := checkAndCorrect(f, created)
			if err != nil {
				_ = f.Close()
				return nil, false, err
			}
			return f, corrected || repaired, nil
		case errors.Is(err, errRetry):
			continue
		default:
			return nil, false, err
		}
	}
	return nil, false, errors.New("ownerfile: file kept appearing and disappearing")
}

var errRetry = errors.New("retry")

// openOrCreate opens the existing file, or creates it with O_EXCL (0600, subject to a umask that
// only narrows). It returns errRetry when it lost a race and the loop should look again.
func openOrCreate(dirfd int, base, path string) (f *os.File, created, fixed bool, err error) {
	f, err = openAt(dirfd, base, path, appendFlags, 0)
	switch {
	case err == nil:
		return f, false, false, nil
	case errors.Is(err, fs.ErrNotExist):
		f, err = openAt(dirfd, base, path, appendFlags|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			return nil, false, false, errRetry
		}
		return f, err == nil, false, err
	case errors.Is(err, syscall.ELOOP), errors.Is(err, syscall.EISDIR), errors.Is(err, syscall.ENXIO):
		return nil, false, false, ErrNotRegular // symlink, directory, FIFO without a reader
	case errors.Is(err, fs.ErrPermission):
		// Our own file with owner write removed (e.g. 0400) is narrower than 0600 and was always
		// corrected. Make it writable through a read-only handle, verified as ours, then try again.
		if err := makeOwnerWritable(dirfd, base, path); err != nil {
			return nil, false, false, err
		}
		return nil, false, true, errRetry
	}
	return nil, false, false, err
}

// makeOwnerWritable opens path read-only without following a link, requires a regular file owned by
// the service identity with a single link, and fchmods that handle to 0600.
func makeOwnerWritable(dirfd int, base, path string) error {
	r, err := openAt(dirfd, base, path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return ErrNotRegular
		}
		return err
	}
	defer r.Close()
	if err := checkIdentity(r); err != nil {
		return err
	}
	return r.Chmod(0o600)
}

// checkAndCorrect verifies the open handle (regular, ours, one link) and narrows its mode to 0600
// with fchmod on the same handle. It reports whether it had to.
func checkAndCorrect(f *os.File, created bool) (bool, error) {
	if err := checkIdentity(f); err != nil {
		return false, err
	}
	st, err := f.Stat()
	if err != nil {
		return false, err
	}
	if created || st.Mode().Perm() == 0o600 {
		return false, nil
	}
	return true, f.Chmod(0o600)
}

// checkIdentity: fstat on the open descriptor, never the path.
func checkIdentity(f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return ErrNotRegular
	}
	if !ownedBy(st, os.Geteuid()) {
		return ErrForeignOwner
	}
	// A second name for the inode means the content (and the permissions we are about to set) are
	// shared with a path we did not create. fs.protected_hardlinks only covers some cases.
	if linkCount(st) > 1 {
		return ErrNotRegular
	}
	return nil
}

// ownedBy reports whether st is owned by uid. A missing Stat_t counts as foreign.
func ownedBy(st fs.FileInfo, uid int) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == uid
}

// linkCount returns st_nlink; a missing Stat_t counts as many links (refused).
func linkCount(st fs.FileInfo) uint64 {
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return ^uint64(0)
	}
	return uint64(s.Nlink)
}
