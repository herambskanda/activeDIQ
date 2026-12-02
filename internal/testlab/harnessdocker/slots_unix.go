//go:build !windows

package harnessdocker

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// defaultSlotDir is fixed rather than os.TempDir(), so processes with different TMPDIRs still share
// the slots; the uid keeps two users on one host from fighting over file permissions.
func defaultSlotDir() string {
	return filepath.Join("/tmp", "activediq-pg-slots-"+strconv.Itoa(os.Getuid()))
}

// acquireSlot takes an exclusive flock on one of n files in dir and returns the function that gives it
// back. With n == 0, or when the lock files cannot be used, it does not limit and does not block: a
// broken limiter must never stop the tests from running.
func acquireSlot(dir string, n int, poll time.Duration) func() {
	if n == 0 {
		return func() {}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		fmt.Fprintf(os.Stderr, "harnessdocker: PostgreSQL slot limit off: %v\n", err)
		return func() {}
	}
	start, noticed := time.Now(), false
	for {
		for i := 0; i < n; i++ {
			f, err := os.OpenFile(filepath.Join(dir, "slot-"+strconv.Itoa(i)), os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				fmt.Fprintf(os.Stderr, "harnessdocker: PostgreSQL slot limit off: %v\n", err)
				return func() {}
			}
			if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
				return func() {
					_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
					_ = f.Close()
				}
			}
			_ = f.Close()
		}
		if !noticed && time.Since(start) >= noticeAt {
			noticed = true
			fmt.Fprintf(os.Stderr, "harnessdocker: waiting for one of %d PostgreSQL slots in %s (%s=%d)\n", n, dir, MaxEnv, n)
		}
		time.Sleep(poll)
	}
}
