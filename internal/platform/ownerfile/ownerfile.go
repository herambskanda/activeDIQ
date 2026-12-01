// Package ownerfile creates and repairs files that only the running service identity may read or
// write (connector contract §8.3a: the shrink baseline).
//
// POSIX: mode 0600, owned by the effective uid. Windows: Go ignores permission bits there, so the
// file would inherit the parent directory's ACL; instead the file gets an explicit, protected
// (non-inheriting) DACL granting FILE_ALL_ACCESS to the process token's user SID and to SYSTEM only,
// built with the typed security-descriptor API (never SDDL strings).
//
// An existing file is trusted only if it is a regular file (no symlink, no reparse point) owned by
// the service identity (Windows: also SYSTEM or BUILTIN\Administrators) with a single hard link. Its owner can always
// rewrite its permissions, so a file owned by anyone else is never "corrected": it is refused.
package ownerfile

import (
	"errors"
	"os"
)

var (
	// ErrForeignOwner: the file exists and is owned by an identity we do not trust. Its content is
	// untrusted and its permissions cannot be made safe; the caller must treat the baseline as not
	// durable-and-private (LOCAL_RECORD_FAILED).
	ErrForeignOwner = errors.New("ownerfile: file is owned by another identity")
	// ErrNotRegular: the path is a symlink, reparse point, directory or device.
	ErrNotRegular = errors.New("ownerfile: path is not a regular file")
)

// OpenAppend opens path for appending, creating it owner-only if absent. If it already exists with
// wider access and a trusted owner, the access is corrected (Windows: the DACL is replaced; POSIX:
// chmod 0600) before the handle is returned; corrected reports that, and the caller must record it
// (the content may have been written by someone else). A foreign owner, a non-regular file or a file
// with more than one hard link is an error (ErrForeignOwner, ErrNotRegular), as is a failure to
// correct.
//
// Check-and-open is one handle (T-0331): the path is opened once, without following a link, and every
// check and correction is made on that open handle (POSIX: O_NOFOLLOW + fstat/fchmod; Windows:
// FILE_FLAG_OPEN_REPARSE_POINT + GetSecurityInfo/SetSecurityInfo). The path is never used again, so a
// principal who swaps it afterwards cannot redirect the check, the correction or the writes.
//
// POSIX only, hard links (T-1218; connector-contract §8.3a): a link count read from a handle is a point-in-time fact, so the
// guarantee that the file is not another file's second name rests on the parent directory. It is
// opened once (O_DIRECTORY|O_NOFOLLOW) and checked on that handle: owned by the effective uid, no
// group or other access, else an error wrapping ErrDirUnsafe and nothing is opened or created. The
// file is then opened with openat relative to that handle. Only the service identity and root can
// add or remove entries in such a directory, so nobody else can link a sibling in and out under the
// path. The same-euid and root cases are not defended (they can rewrite the baseline anyway).
func OpenAppend(path string) (f *os.File, corrected bool, err error) { return openAppend(path) }

// afterOpenHook is nil in production. Tests set it to swap the path between the open and the checks
// to prove that nothing is done by path after the single open.
var afterOpenHook func()

// afterDirCheckHook is nil in production. Tests set it to rename or replace the parent directory
// between the check of its handle and the openat, to prove the file is opened in the checked one.
var afterDirCheckHook func()

// CreateTemp creates a new, uniquely named, write-only file in dir that is owner-only from the
// instant it exists (no window with an inherited ACL), for write-then-rename. pattern is as for
// os.CreateTemp.
func CreateTemp(dir, pattern string) (*os.File, error) { return createTemp(dir, pattern) }
