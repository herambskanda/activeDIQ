//go:build !windows

package ownerfile

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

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
