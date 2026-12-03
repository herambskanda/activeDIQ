package ownerfile

import "errors"

// ErrUnsafe is the parent of every refusal made by ReadFile (and wrapped, with ErrForeignOwner or
// ErrNotRegular where one applies): the file is not a regular file owned by a trusted identity with
// access for the service identity (and SYSTEM on Windows) only. Its content was not read.
var ErrUnsafe = errors.New("ownerfile: file is not restricted to the service identity")

// ErrDirUnsafe is returned (wrapped) when the state directory is not a real directory owned by the
// service identity with access for the service identity (and SYSTEM on Windows) only. On POSIX,
// OpenAppend and ReadFile return it too when the file's parent fails that check (T-1218).
var ErrDirUnsafe = errors.New("ownerfile: state directory is not restricted to the service identity")

// MaxReadSize bounds Dir.ReadFile: the files held here are small identifier lists.
const MaxReadSize = 64 << 20
